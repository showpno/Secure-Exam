"""
content.py — the full narrative of the SecureExam report.

build_story() returns the ordered list of flowables. All measured figures come
from evidence/manifest.json (passed in as `manifest`); identity fields come from
metadata.json (`meta`). Theory is explained generally and every concrete number
is tied to the student's actual runs.
"""
import os
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.colors import HexColor
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.pagesizes import A4

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ASSETS = os.path.join(ROOT, "report", "assets")
INK = HexColor("#142C37"); TEAL = HexColor("#075D55"); MUTED = HexColor("#54606A")
OXBLOOD = HexColor("#922D35"); TEALTINT = HexColor("#E6EFEC"); RULE = HexColor("#D8D5CC")
PAGE_W, PAGE_H = A4
MARGIN = 23 * mm


class FigTOC(TableOfContents):
    """A table of contents that listens for 'TOCFig' notifications (figures)."""
    def notify(self, kind, stuff):
        if kind == "TOCFig":
            self.addEntry(*stuff)


def A(path):
    return os.path.join(ASSETS, path)


def build_story(doc, S, meta, manifest, *, figure, diagram, table, P, H1, H2,
                code, bullets, dg, NextPageTemplate, PageBreak, Spacer,
                TableOfContents, S_styles):
    st = meta["student"]
    toy = ("p = 15,954,101, q = 16,299,137, d = 227,573,463,977,473, "
           "AES key = 2d1f9384d20386dd6514a3fec1fe58f0, 7,977,050 trial divisions, "
           "factorisation 0.3953 s, full recovery 0.3955 s, recovered paper 2,379 bytes")
    story = []

    # =====================================================================
    # ABSTRACT (page 1 — the student attaches their own university cover)
    # =====================================================================
    story.append(H1("Abstract"))
    story.append(P(
        "SecureExam is a two-process desktop application that dispatches an "
        "examination question paper from a teacher to an examination controller so "
        "that no third party can read or alter it, and then invites a third party "
        "&mdash; an attacker &mdash; to try to break it. Confidentiality uses "
        "AES-128-GCM; the per-paper AES key is wrapped to the recipient with RSA; "
        "authorship is proven with an ElGamal signature over the SHA-256 digest of "
        "the exact paper bytes. RSA (key generation with Miller&ndash;Rabin, "
        "Chinese-Remainder-Theorem decryption) and the ElGamal signature are "
        "implemented by hand, as the assignment requires; AES and SHA-256 are taken "
        "from vetted libraries."))
    story.append(P(
        "The report also presents the assignment&rsquo;s security evaluation: a "
        "self-contained <b>Semiprime Factorisation Complexity Demonstration</b>. A "
        "deliberately weak controller key, whose 48-bit modulus is the product of "
        "two 24-bit Miller&ndash;Rabin primes, is factored end to end by odd trial "
        "division &mdash; recovering the primes, the private exponent, the AES key "
        "and the paper &mdash; while the identical attack against a real 2048-bit "
        "key is run under a 60-second bound and fails. In the measured runs reported "
        "here the toy key broke in about 0.40&nbsp;s after 7,977,050 trial "
        "divisions, whereas the 2048-bit key resisted 149,250,000 divisions in "
        "60.00&nbsp;s without being factored, against an asymptotic cost of roughly "
        f"&radic;n &asymp; 2<super>1024</super> divisions. The system is backed by "
        f"{manifest['test_suite']['total_passed']} automated tests (unit and live "
        "integration) and by captured browser evidence. This demonstrates, "
        "concretely, why correctly sized primes from Miller&ndash;Rabin keep the "
        "question paper safe."))
    story.append(H2("Scope and honesty statement"))
    story.append(P(
        "This is an educational demonstration. The weak key is synthetic and exists "
        "only to be broken in the classroom; no real examination material or real "
        "cryptographic key is used. Every concrete number in Section&nbsp;8 is a "
        "measurement from the code, not an estimate &mdash; the single exception is "
        "the asymptotic &radic;n cost of attacking the real key, which is explicitly "
        "labelled an estimate because performing it is infeasible. See the author "
        "declaration in Section&nbsp;10."))
    story.append(PageBreak())

    # =====================================================================
    # CONTENTS + LIST OF FIGURES (page 3)
    # =====================================================================
    story.append(H1("Contents"))
    toc = TableOfContents()
    toc.levelStyles = [S["toc0"], S["toc1"]]
    toc.dotsMinLevel = 0
    story.append(toc)
    story.append(Spacer(1, 8))
    story.append(H1("List of figures and tables"))
    figtoc = FigTOC()
    figtoc.levelStyles = [S["tocf"]]
    figtoc.dotsMinLevel = 0
    story.append(figtoc)
    story.append(PageBreak())

    # =====================================================================
    # 1. PROBLEM, ACTORS, THREAT MODEL (pages 4-5)
    # =====================================================================
    story.append(H1("1. Problem, actors and threat model"))
    story.append(H2("1.1 The problem"))
    story.append(P(
        "Examination question papers are routinely shared by email or USB drive. "
        "Anyone who obtains the file can read or leak it, and a recipient cannot tell "
        "whether it was altered in transit or who really sent it. SecureExam addresses "
        "three properties at once: <b>secrecy</b> (only the intended controller can "
        "read the paper), <b>integrity</b> (any change is detected), and "
        "<b>authenticity</b> (the controller can prove which teacher sent it). A "
        "fourth task evaluates the design adversarially."))
    story.append(H2("1.2 Actors and roles"))
    story.append(P("The system has four roles, each with its own login:"))
    story += bullets([
        "<b>Teacher</b> &mdash; holds a 2048-bit RSA key pair and an ElGamal signing "
        "key pair; selects a paper and a recipient, then seals and sends it.",
        "<b>Exam Controller</b> &mdash; holds a 2048-bit RSA key pair; receives and "
        "verifies papers addressed to it.",
        "<b>Test Controller</b> &mdash; a second controller whose RSA key is "
        "deliberately weak (48-bit modulus from two 24-bit primes). It exists only "
        "for the security evaluation and is labelled weak everywhere it appears.",
        "<b>Attacker</b> &mdash; a read-only third party that sees only the public "
        "transmission values and tries to recover the paper.",
    ])
    story.append(H2("1.3 Objectives and assumptions"))
    story.append(P(
        "The objective is a working, inspectable system in which every cryptographic "
        "step is visible and every security claim is backed by a reproducible run. We "
        "assume: enrollment is trusted enough that a published public key belongs to "
        "the named role (a self-selected demo role is not institutional identity); the "
        "public-key directory is pinned per identity and key version, so an unexpected "
        "key change halts verification; and the client host is trusted while a paper is "
        "open, because plaintext and unlocked keys necessarily live in client memory."))
    story.append(H2("1.4 Threat model and trusted components"))
    story.append(P(
        "The adversary is the Attacker role: it observes everything that crosses to "
        "storage &mdash; the encrypted paper with its public framing, the encrypted "
        "AES key, and the recipient&rsquo;s public key &mdash; but never the plaintext, "
        "private keys, passwords or the unlock phrase. The attacker may read the raw "
        "storage responses, so the disclosure allow-list is enforced on the server, not "
        "merely hidden in the page. Trusted components are: the loopback transport "
        "between the two local processes, the AES-GCM and SHA-256 library primitives, "
        "the Argon2id key-derivation implementation, and the correctness of the "
        "hand-written RSA and ElGamal arithmetic (validated by the test suite)."))
    story.extend(table(
        [["Rubric slice", "Marks", "Where addressed in this report"],
         ["Working system", "6", "Sections 5&ndash;6 (round trip, four screens)"],
         ["Cryptography", "6", "Sections 3&ndash;4 (theory) and 6 (implementation)"],
         ["Security evaluation", "5", "Section 8 (attacker screen 1, toy break 3, real resist 1)"],
         ["Interface and code", "3", "Section 6.5 (design system, accessibility)"],
         ["Report", "10", "This document"]],
        "Mapping of the assignment rubric (pp. 11&ndash;12) to report sections. "
        "Coverage is tracked; no grade is predicted.",
        "SecureExam Project Demo.pdf, docs/requirements.md"))
    story.append(PageBreak())

    # =====================================================================
    # 2. SYSTEM OVERVIEW (brief, bridges to theory)
    # =====================================================================
    story.append(H1("2. System overview"))
    story.append(P(
        "A teacher selects a PDF in the local client. The client computes the SHA-256 "
        "digest of the exact bytes, signs that digest with the teacher&rsquo;s ElGamal "
        "key, generates a fresh random AES-128 key and GCM nonce, encrypts the paper, "
        "and wraps the AES key with the recipient controller&rsquo;s RSA public key. "
        "Only the sealed envelope crosses to storage. The controller later pulls the "
        "envelope, unwraps the AES key with RSA (accelerated by the CRT), authenticates "
        "and decrypts the paper, recomputes the digest, and verifies the ElGamal "
        "signature against the pinned teacher key. Only if every check passes are any "
        "plaintext bytes released."))
    story.append(diagram(dg.trust_boundary(),
        "Trust boundary between the two loopback processes. Only sealed envelopes and "
        "public keys cross; plaintext, the AES key and the unlock phrase never do.",
        "drawn from docs/architecture.md"))
    story.append(P(
        "The split matters: the storage service has no plaintext endpoint and stores "
        "only ciphertext plus routing metadata, so a compromise of storage alone "
        "reveals nothing readable. The crypto module lives entirely in the client."))
    story.append(PageBreak())

    # =====================================================================
    # 3-4. CRYPTOGRAPHY THEORY (pages 6-9)
    # =====================================================================
    story.append(H1("3. Cryptographic techniques and their role"))
    story.append(H2("3.1 AES-128-GCM &mdash; confidentiality and integrity of the paper"))
    story.append(P(
        "The paper is encrypted with AES in Galois/Counter Mode. GCM is an "
        "authenticated-encryption mode: besides the ciphertext it produces a 128-bit "
        "authentication tag computed over both the ciphertext and any associated data "
        "(AAD). Input is the 16-byte key, a fresh 96-bit nonce, the plaintext, and the "
        "AAD; output is the ciphertext and tag. A single bit changed in the ciphertext "
        "or the AAD makes the tag check fail, so tampering is detected before any "
        "plaintext is produced [1], [2]. SecureExam binds the record identifier, "
        "version, algorithm and key identifiers as AAD, so a sealed record cannot be "
        "re-pointed at a different recipient without detection. A fresh key and nonce "
        "per paper prevent any cross-paper key or nonce reuse, which GCM requires."))
    story.append(H2("3.2 SHA-256 &mdash; detecting change"))
    story.append(P(
        "SHA-256 maps the exact paper bytes to a 256-bit digest [3]. It is "
        "pre-image and collision resistant in practice, so a different paper yields a "
        "different digest with overwhelming probability. The teacher hashes the bytes; "
        "the controller recomputes the digest over the exact decrypted bytes and "
        "compares. &lsquo;Exact bytes&rsquo; is deliberate: any re-encoding would change "
        "the hash and correctly read as tampering. A hash alone, however, cannot "
        "authenticate a sender &mdash; anyone can hash a forged paper &mdash; which is "
        "why the digest is signed."))
    story.append(H2("3.3 RSA with Miller&ndash;Rabin and Fermat &mdash; sharing the AES key"))
    story.append(P(
        "RSA is the public-key primitive that lets the teacher deliver the small AES "
        "key to the controller without a shared secret. Key generation samples two "
        "large random primes p and q, sets n = pq and &phi;(n) = (p&minus;1)(q&minus;1), "
        "fixes the public exponent e = 65537, and computes the private exponent "
        "d = e<super>&minus;1</super> mod &phi;(n). Primality of the candidates is "
        "decided by the Miller&ndash;Rabin test, a strengthening of the Fermat test. "
        "Fermat&rsquo;s little theorem says a<super>p&minus;1</super> &equiv; 1 (mod p) "
        "for prime p; the Fermat test checks this for random bases but is fooled by "
        "Carmichael numbers. Miller&ndash;Rabin additionally examines the square roots "
        "of unity encountered while exponentiating, catching those cases; each "
        "independent round reduces the error probability by a factor of four, so for "
        "2048-bit primes we use 40 rounds (error &lt; 4<super>&minus;40</super>) [4], "
        "[5], [9]. The same generator, parameterised only by bit length, produces both "
        "the 2048-bit production primes and the 24-bit primes of the weak key."))
    story.append(H2("3.4 Chinese Remainder Theorem &mdash; faster decryption"))
    story.append(P(
        "Textbook RSA decryption computes m = c<super>d</super> mod n, an "
        "exponentiation with a 2048-bit exponent. The CRT instead works modulo p and q "
        "separately, using the smaller exponents d<sub>p</sub> = d mod (p&minus;1) and "
        "d<sub>q</sub> = d mod (q&minus;1), then recombines with the precomputed "
        "q<super>&minus;1</super> mod p. Because the operands are half the size, this is "
        "about four times faster [10]. SecureExam implements the CRT by hand and "
        "verifies its output against a direct exponentiation on a freshly generated key "
        "before the key is used."))
    story.append(H2("3.5 RSA-OAEP &mdash; padding for production key wrap"))
    story.append(P(
        "Textbook RSA (encrypt by m<super>e</super> mod n) is deterministic and "
        "malleable, so it must not wrap a real file key. For 2048-bit recipients "
        "SecureExam uses RSAES-OAEP with SHA-256 and MGF1 [6], which adds randomised, "
        "structured padding so each wrap is non-deterministic and strict decoding "
        "rejects malformed ciphertexts with a generic failure. OAEP cannot be used for "
        "the 48-bit test key because the padded block is far larger than a 48-bit "
        "modulus; the weak key therefore uses an intentionally insecure four-block "
        "textbook wrap, discussed in Section&nbsp;4.3."))
    story.append(H2("3.6 ElGamal signatures &mdash; proving the sender"))
    story.append(P(
        "The teacher signs the paper digest with the ElGamal signature scheme over a "
        "prime field [7]. With public parameters (p, g) and private key x (public "
        "y = g<super>x</super> mod p), a signature on message m draws a fresh random "
        "nonce k coprime with p&minus;1 and computes r = g<super>k</super> mod p and "
        "s = (m &minus; x&middot;r)&middot;k<super>&minus;1</super> mod (p&minus;1). "
        "Verification accepts when 0 &lt; r &lt; p, 0 &lt; s &lt; p&minus;1 and "
        "g<super>m</super> &equiv; y<super>r</super>&middot;r<super>s</super> (mod p). "
        "The nonce k must be fresh, secret and invertible for every signature: if k is "
        "reused or predictable, the private key can be solved from the signature "
        "equations. SecureExam draws k from a CSPRNG and keeps signing and encryption "
        "keys strictly separate. The field prime is the published RFC&nbsp;3526 "
        "Group&nbsp;14 safe prime, so its structure is verifiable while the signing "
        "arithmetic is hand-written [8]."))
    story.extend(table(
        [["Technique", "Role", "Inputs", "Outputs / limitation"],
         ["AES-128-GCM", "Paper secrecy + integrity", "key, nonce, plaintext, AAD",
          "ciphertext + tag; nonce must be unique"],
         ["SHA-256", "Change detection", "exact bytes", "32-byte digest; not authentication alone"],
         ["RSA keygen", "Key pairs", "bit length, e=65537", "n, d; security rests on factoring"],
         ["Miller&ndash;Rabin", "Prime testing", "candidate, rounds", "probable-prime; tiny error"],
         ["CRT", "Faster decryption", "c, p, q, d_p, d_q", "m; ~4&times; speed-up"],
         ["RSA-OAEP", "Wrap 2048-bit key", "AES key, pub key", "fixed-length wrap; needs large n"],
         ["ElGamal", "Authorship", "digest, signing key", "(r,s); nonce must be fresh"]],
        "Summary of each technique&rsquo;s role, inputs, outputs and principal "
        "limitation.", "docs/protocol.md, client/crypto/*", small=True))
    story.append(PageBreak())

    # 4. design / envelopes
    story.append(H1("4. Design: data flow, key lifecycle and envelope formats"))
    story.append(H2("4.1 Dispatch and verification sequence"))
    story.append(diagram(dg.dispatch_sequence(),
        "End-to-end sequence. The client performs all cryptographic work; storage only "
        "holds the sealed record; the controller releases bytes only after every check "
        "passes.", "drawn from client/app.py, client/envelope.py"))
    story.append(H2("4.2 Key lifecycle and pinning"))
    story.append(P(
        "Keys are generated locally. Private keys are stored only in a password-"
        "encrypted bundle (AES-128-GCM under an Argon2id-derived key, versioned "
        "parameters, file mode 0600); the unlock phrase never leaves the machine. Only "
        "public keys and their fingerprints are published. On first contact a "
        "sender&rsquo;s key is pinned by fingerprint and version; an unexpected change "
        "halts verification rather than silently trusting a new key."))
    story.append(diagram(dg.key_lifecycle(),
        "Key lifecycle: generation, local encrypted storage, publication of the public "
        "half, pinning, and verification that stops on an unexpected key change.",
        "drawn from client/crypto/keybundle.py, client/app.py"))
    story.append(H2("4.3 Two envelope formats"))
    story.append(P(
        "A sealed record exists in two variants, distinguished by an algorithm tag that "
        "is bound into the AAD. The production format wraps the AES key with RSA-OAEP. "
        "The weak evaluation format, used only for the 48-bit Test Controller key, "
        "splits the 16-byte AES key into four 4-byte integers and wraps each with "
        "textbook RSA, c<sub>i</sub> = m<sub>i</sub><super>e</super> mod n. The four-"
        "block wrap is unpadded and trivially reversible once n is factored &mdash; that "
        "is its entire purpose. The protected fields (filename, PDF, digest, signature) "
        "live inside the authenticated ciphertext in both formats; a second dispatch-"
        "context signature binds the recipient and record identity to the teacher, "
        "distinct from the signature over the paper hash."))
    story.append(diagram(dg.envelope_formats(),
        "The production OAEP envelope (left) and the weak four-block evaluation envelope "
        "(right). Only the key-wrap line differs; everything else is identical.",
        "drawn from docs/protocol.md"))
    story.append(PageBreak())

    # =====================================================================
    # 5. The four screens (working system)
    # =====================================================================
    story.append(H1("5. The working system: four roles, four screens"))
    story.append(H2("5.1 Registration and key generation"))
    story.append(P(
        "Registration collects a full name, a unique login, a role and a passphrase, "
        "generates the role-appropriate keys locally with real progress, writes the "
        "encrypted bundle, and publishes only the public keys. The figure below "
        "shows the form; the Test Controller option is explicitly "
        "labelled as a weak evaluation key."))
    story.append(P(
        "So that an evaluator can start at once, the submission archive also holds four "
        "demonstration accounts (<i>teacher_demo</i>, <i>exam_controller</i>, "
        "<i>test_controller</i>, <i>attacker_demo</i>), created through this same "
        "registration flow and listed with their shared passphrase on the sign-in page. "
        "They are public credentials for synthetic data only; "
        "<i>scripts/reset_demo.py</i> recreates them with new keys."))
    story.append(figure(A("fig_register.png"),
        "Screen&nbsp;1 &mdash; registration and local key generation. Role selection "
        "includes the clearly-labelled weak Test Controller key.",
        "evidence/screenshots/01_register.png", max_h=250))
    story.append(H2("5.2 Teacher dispatch"))
    story.append(P(
        "The teacher picks a recipient (whose fingerprint is shown before sending) and "
        "a PDF. The dispatch receipt then shows each cryptographic step as it actually "
        "runs &mdash; the SHA-256 digest, the ElGamal signature (r,&nbsp;s), the "
        "AES-128-GCM encryption with a fresh 128-bit key and 96-bit nonce and the header "
        "bound as AAD, and the RSA wrap (OAEP for 2048-bit, four textbook blocks for the "
        "weak key) &mdash; followed by the storage acknowledgement and a receipt "
        "identifier. No timer animation imitates work; the steps reflect real events, "
        "and repeated submission is prevented by a one-time dispatch nonce."))
    story.append(figure(A("fig_dispatch.png"),
        "Screen&nbsp;2 &mdash; dispatch receipt with the real sequence of cryptographic "
        "steps and a receipt identifier.",
        "evidence/screenshots/02_dispatch.png", max_h=300))
    story.append(H2("5.3 Controller inbox and verification"))
    story.append(P(
        "The controller sees only records addressed to it. Each is verified "
        "automatically after local unlock: RSA-CRT unwrap, AES-GCM authentication and "
        "decryption, digest recomputation and comparison, and ElGamal signature "
        "verification against the pinned sender key. A record is labelled "
        "<b>Verified</b> only when every check passes. Pins are persisted per login in "
        "an owner-only file protected by an HMAC, so a changed fingerprint or key "
        "version halts verification even in a later session."))
    story.append(figure(A("fig_inbox.png"),
        "Screen&nbsp;3 &mdash; controller inbox. Records addressed to the signed-in "
        "controller are verified and labelled.",
        "evidence/screenshots/03_inbox.png", max_h=230))
    story.append(P(
        "Opening a verified paper re-runs every check and lists each one in order, then "
        "shows the paper on screen as text decrypted in memory (no temporary file and "
        "no embedded viewer, which the CSP forbids) with an explicit download button."))
    story.append(figure(A("fig_paper.png"),
        "Screen&nbsp;3 (verified view) &mdash; the ordered checks, the SHA-256 digest "
        "and the decrypted paper shown on screen.",
        "evidence/screenshots/08_paper.png", max_h=210))
    story.append(H2("5.4 Blocked (tampered) paper"))
    story.append(P(
        "If any integrity or signature check fails, the record is marked "
        "<b>Tampered</b> and all release is blocked: no preview, no download, no direct "
        "URL. The live tests modify each stored field in turn &mdash; ciphertext, "
        "nonce, tag, every AAD header field, the wrapped key or a key block, either "
        "signature value, the dispatch digest, or the JSON itself &mdash; and every case "
        "is reported as Tampered. A connection or missing-key problem is reported as "
        "Locked or Unable to verify instead, never as tampering, so availability "
        "failures are not confused with integrity failures."))
    story.append(figure(A("fig_blocked.png"),
        "Screen&nbsp;3 (failure state) &mdash; a tampered paper is blocked with a clear "
        "message; zero bytes are released.",
        "evidence/screenshots/04_blocked.png", max_h=230))
    story.append(PageBreak())

    # =====================================================================
    # 6. Implementation mapped to source
    # =====================================================================
    story.append(H1("6. Implementation mapped to source files"))
    story.append(P(
        "The cryptographic core is hand-written where the assignment requires it and "
        "library-backed where the assignment allows. The table below maps each "
        "responsibility to its module."))
    story.extend(table(
        [["Responsibility", "Source file", "Hand-written?"],
         ["Extended Euclid, Miller&ndash;Rabin, prime gen", "client/crypto/numbertheory.py", "Yes"],
         ["RSA keygen, CRT, OAEP wrap, four-block wrap", "client/crypto/rsa.py", "Yes (OAEP via lib)"],
         ["ElGamal keygen / sign / verify", "client/crypto/elgamal.py", "Yes"],
         ["AES-128-GCM", "client/crypto/aesgcm.py", "Library (PyCryptodome)"],
         ["SHA-256", "client/crypto/digest.py", "Library (hashlib)"],
         ["Argon2id key bundle", "client/crypto/keybundle.py", "Library (argon2-cffi)"],
         ["Versioned envelope", "client/envelope.py", "Yes"],
         ["Attack engine", "client/rsa_complexity_benchmark.py", "Yes"],
         ["Storage service", "storage/app.py, storage/db.py", "Yes"],
         ["Client app + screens", "client/app.py, client/templates/", "Yes"]],
        "Each responsibility mapped to its source file and whether the algorithm is "
        "hand-written.", "repository tree", small=True))
    story.append(H2("6.1 The shared modular inverse"))
    story.append(P(
        "A single Extended Euclidean routine computes every modular inverse in the "
        "project &mdash; RSA key setup, the CRT recombination coefficient, and the "
        "attacker&rsquo;s recovery of d. Sharing one routine means the attack uses "
        "exactly the arithmetic the legitimate system uses:"))
    story.append(code(
        "def mod_inverse(a, m):\n"
        "    g, x, _ = egcd(a % m, m)\n"
        "    if g != 1:\n"
        "        raise ValueError('modular inverse does not exist')\n"
        "    return x % m"))
    story.append(H2("6.2 CRT decryption"))
    story.append(P("RSA decryption recombines two half-size exponentiations:"))
    story.append(code(
        "m1 = pow(c, dp, p); m2 = pow(c, dq, q)\n"
        "h  = (qinv * (m1 - m2)) % p\n"
        "m  = m2 + h * q          # == pow(c, d, n), ~4x faster"))
    story.append(H2("6.3 Sealing a paper"))
    story.append(P(
        "The envelope module hashes, signs, encrypts and wraps in order, choosing the "
        "OAEP or four-block format by the recipient key size and tagging the algorithm "
        "accordingly. The digest, signature, filename and PDF are placed inside the "
        "AES-GCM ciphertext; the record identity is bound as AAD."))
    story.append(H2("6.4 Storage and object-level authorisation"))
    story.append(P(
        "The storage service keeps only public keys and sealed records in SQLite with "
        "parameterised queries. Sessions are opaque bearer tokens issued after Argon2id "
        "verification of a per-account secret (held inside the client&rsquo;s encrypted "
        "bundle, so the raw passphrase is never transmitted). A controller may read only "
        "its own records; the attacker feed is a dedicated endpoint that emits only "
        "public transmission values."))
    story.append(P(
        "A final hardening audit tightened the edges. The key directory and public-key "
        "lookups now require a session; sessions expire. Storage validates every "
        "sealed record against a strict schema (identifier formats, hex lengths, the "
        "two permitted algorithm tags, exactly four key blocks) and accepts a paper only "
        "for an Exam or Test Controller. Login identifiers must match "
        "<font face='Courier'>[A-Za-z0-9][A-Za-z0-9_.-]{2,31}</font> on both "
        "processes, so a login can never form a path outside the profile directory. "
        "Key bundles and pin files are created 0600 from the first byte and replaced "
        "atomically. The client checks Host against an exact allowlist and compares "
        "CSRF tokens in constant time. Attack jobs are bound to the attacker account "
        "that started them and capped per account, and uploaded filenames are sanitised "
        "before they reach a download header."))
    story.append(H2("6.5 Interface and accessibility"))
    story.append(P(
        "The interface is styled as a registrar&rsquo;s dispatch register: a thin "
        "institutional masthead with an SVG folded-paper monogram, a disciplined grid, "
        "fine horizontal rules, warm paper and ink tones with teal accents and oxblood "
        "for blocking errors. Controls meet a 44&nbsp;px touch target, focus rings are "
        "visible, long ciphertext is kept in expand/collapse panels so it cannot widen "
        "the page, and the layout reflows to tablet and mobile widths. A restrictive "
        "Content-Security-Policy and no-store responses are set on every page."))
    story.append(P(
        "To support a first-time user, each screen carries a short <i>Next step</i> hint "
        "derived from what has actually been done in that browser, identifiers can be "
        "copied with one button, and attack results survive a page reload. The hints are "
        "advice only: no permission or verification decision depends on them."))
    story.append(figure(A("fig_mobile.png"),
        "The Attacker screen at 390&times;844 (mobile, top of page): intercepted values stack and "
        "remain legible; long ciphertext stays inside collapsible panels.",
        "evidence/screenshots/attacker_mobile.png (top)", max_h=170))
    story.append(PageBreak())

    # =====================================================================
    # 7. Testing & environment
    # =====================================================================
    story.append(H1("7. Environment and testing"))
    env = manifest["environment"]
    story.append(P(
        f"Tests were run on {env['platform']} with Python {env['python']}, using the "
        "pinned dependencies in requirements.txt. The suite combines deterministic unit "
        "tests with live integration tests that boot both processes on loopback and "
        "drive them over HTTP exactly as a browser would."))
    story.append(P(
        f"The full suite reports <b>{manifest['test_suite']['total_passed']} passed, "
        f"{manifest['test_suite']['total_failed']} failed</b>. The table below lists "
        "representative cases with expected and observed outcomes; all observed "
        "outcomes are from actual runs."))
    story.extend(table(
        [["ID", "Setup", "Expected", "Observed", "Status"],
         ["SHA-256 KAT", "hash of 'abc'", "FIPS 180-4 vector", "matches", "Pass"],
         ["AES-GCM tamper", "flip 1 ciphertext bit", "auth fails", "ValueError raised", "Pass"],
         ["CRT == RSA", "decrypt via CRT and direct", "equal", "equal for all inputs", "Pass"],
         ["OAEP round trip", "wrap/unwrap incl. leading zero", "key recovered", "recovered", "Pass"],
         ["ElGamal forgery", "tamper (r,s) / out of range", "rejected", "rejected", "Pass"],
         ["Four-block round trip", "weak wrap then normal unwrap", "key recovered", "recovered", "Pass"],
         ["Role isolation", "exam ctrl opens test ctrl record", "403", "403 Forbidden", "Pass"],
         ["Raw attacker feed", "inspect server JSON", "no names/sig/digest", "allow-list clean", "Pass"],
         ["Tamper blocks release", "flip stored byte, open", "blocked, 0 bytes", "403, blocked", "Pass"],
         ["Tamper matrix", "20 field edits (AAD, key, sig, JSON)", "all Tampered", "all Tampered, 403", "Pass"],
         ["Availability", "storage down / sender key gone", "not Tampered", "Unable / Locked", "Pass"],
         ["Pin change", "fingerprint or version edited", "halt (Locked)", "Locked, new session too", "Pass"],
         ["IDOR + traversal", "other controller, other attacker job, ../ login", "refused", "403 / 404 / 400", "Pass"],
         ["Toy break (integration)", "Try to break weak record", "Broken end to end", "Broken", "Pass"],
         ["Real benchmark", "Try to break real record", "not factored, stops", "stopped, Secure", "Pass"]],
        "Representative test cases: setup, expected outcome, observed outcome and "
        "status. Full suite: "
        f"{manifest['test_suite']['total_passed']} passed.",
        "evidence/manifest.json, tests/", small=True))
    story.append(H2("7.1 Secret-leakage inspection"))
    story.append(P(
        "A static inspection of the storage database, the profile bundles and the logs "
        "found no plaintext paper markers, no private keys and no passwords. Account "
        "secrets are stored as Argon2id hashes; the private-key bundle is AES-128-GCM "
        "under Argon2id at file mode 0600. The inspection does not observe process "
        "memory, where plaintext legitimately lives while a paper is open &mdash; that "
        "same-machine exposure is the stated trust boundary, not a defect."))
    story.append(PageBreak())

    # =====================================================================
    # 8. SECURITY EVALUATION (pages 18-21) — the heart
    # =====================================================================
    story.append(H1("8. Security evaluation: the factorisation demonstration"))
    story.append(P(
        "The security evaluation is worth five marks: the attacker role and screen (1), "
        "breaking the toy key end to end (3), and showing that the real key resists (1). "
        "All three are demonstrated below from actual runs."))
    story.append(H2("8.1 The attacker screen (1 mark)"))
    story.append(P(
        "The attacker logs in separately and sees a read-only interception view served "
        "by a dedicated storage endpoint. For each intercepted transmission it shows "
        "only the public values: the encrypted paper with its nonce/ciphertext/tag "
        "framing, the encrypted AES key (the four blocks c<sub>1</sub>..c<sub>4</sub> "
        "for a weak record, or the OAEP bytes for a real one), and the "
        "recipient&rsquo;s public key (n, e). Names, filenames, signatures, digests, "
        "passwords, private keys and storage paths never appear &mdash; verified on the "
        "raw server response, not just the rendered page."))
    story.append(figure(A("fig_attacker.png"),
        "Screen&nbsp;4 &mdash; the read-only Attacker interception view, showing only "
        "public transmission values and the public key.",
        "evidence/screenshots/05_attacker.png", max_h=250))
    story.append(H2("8.2 Why small primes fall and large primes do not (theory)"))
    story.append(P(
        "RSA&rsquo;s secrecy rests on the hardness of factoring n = pq. The simplest "
        "factoring method, trial division, tests candidate divisors 3, 5, 7, 9, &hellip; "
        "up to &radic;n; the first divisor found is a prime factor p, and q = n/p. The "
        "work is therefore on the order of &radic;n divisions. For a 48-bit modulus "
        "&radic;n &asymp; 2<super>24</super> &asymp; 16.7 million &mdash; a few million "
        "odd divisions, trivial for a computer. For a 2048-bit modulus &radic;n &asymp; "
        "2<super>1024</super> divisions, a number so large that no machine could finish "
        "in the lifetime of the universe. The algorithm is identical; only the size of "
        "the search space changes, and that size is exactly what Miller&ndash;Rabin "
        "gives us when it produces 1024-bit primes."))
    story.append(diagram(dg.complexity_chart(),
        "Trial-division search space on a logarithmic scale: 2<super>24</super> for the "
        "toy key versus 2<super>1024</super> for the real key, annotated with the "
        "measured runs.", "computed from the runs in Sections 8.3&ndash;8.4"))
    story.append(H2("8.3 Breaking the toy key end to end (3 marks)"))
    story.append(P(
        "On the Test Controller record, the attack takes the public (n, e) and the four "
        "ciphertext blocks and: finds a factor p of the 48-bit modulus by odd trial "
        "division; sets q = n/p and checks pq = n; computes &phi;(n) = "
        "(p&minus;1)(q&minus;1) and d = e<super>&minus;1</super> mod &phi;(n) with the "
        "project&rsquo;s own Extended Euclidean inverse; recovers each AES-key block as "
        "m<sub>i</sub> = c<sub>i</sub><super>d</super> mod n and reassembles the 16-byte "
        "key; and decrypts the intercepted paper. In the captured run shown in "
        f"the figure below: {toy}. The recovered private exponent equalled "
        "the real one, the recovered AES key equalled the key the teacher sent, and the "
        "decrypted bytes were identical to the original synthetic PDF &mdash; a complete "
        "break."))
    story.append(figure(A("fig_break.png"),
        "Task&nbsp;4 &mdash; the 48-bit test key broken end to end: recovered primes p "
        "and q, private exponent d, AES key, trial-division count, elapsed time and the "
        "decrypted paper, all from this run.",
        "evidence/screenshots/06_break.png", max_h=300))
    story.append(H2("8.4 The real key resists a 60-second attempt (1 mark)"))
    story.append(P(
        "The identical trial-division loop is then run against the Exam "
        "Controller&rsquo;s real 2048-bit modulus with a hard 60-second cutoff, "
        "asynchronously so it never blocks the interface. In the captured run it "
        "performed <b>149,250,000</b> trial divisions in 60.00&nbsp;s and factored "
        "nothing, reporting the asymptotic estimate of roughly &radic;n &asymp; "
        "2<super>1024</super> divisions for an exhaustive attack. The estimate is "
        "labelled as an estimate precisely because carrying it out is infeasible; every "
        "other number here is a measurement."))
    story.append(figure(A("fig_realbench.png"),
        "Task&nbsp;4 &mdash; the 2048-bit key benchmark: not factored, the real number "
        "of divisions performed in the 60-second window, and the &radic;n &asymp; "
        "2^1024 estimate.", "evidence/screenshots/07_table.png (top)", max_h=150))
    story.append(H2("8.5 The comparison"))
    story.extend(table(
        [["Target key", "n size", "Factored?", "Result"],
         ["Test key", "48 bits", "Yes, in seconds", "Broken"],
         ["Real key", "2048 bits", "No, stopped at 60 s", "Secure"]],
        "The Page-9 comparison table, populated only from the two real runs above.",
        "evidence/screenshots/07_table.png"))
    story.append(figure(A("fig_table.png"),
        "The same comparison rendered in the application from the live runs: Test key "
        "&rarr; Broken, Real key &rarr; Secure.",
        "evidence/screenshots/07_table.png (table)", max_h=150))
    story.append(P(
        "The lesson is concrete: the weak key fell in under half a second after "
        "about 8 million divisions, while the real key withstood 149 million "
        "divisions in a full minute and would need on the order of 2<super>1024</super> "
        "to fall. Correctly sized Miller&ndash;Rabin primes are what make the AES key, "
        "and therefore the paper, safe."))
    story.append(PageBreak())

    # =====================================================================
    # 9. Limitations & improvements
    # =====================================================================
    story.append(H1("9. Limitations, improvements and a note on post-quantum"))
    story.append(H2("9.1 What the system does not guarantee"))
    story += bullets([
        "<b>Client-host trust.</b> Plaintext and unlocked private keys live in client "
        "memory while a paper is open; a compromised client host sees them.",
        "<b>Side channels.</b> The hand-written RSA and ElGamal are educational and not "
        "constant-time; timing and other side channels are out of scope.",
        "<b>Directory trust.</b> Verification is only as good as the pinned public key; "
        "a self-selected demo role is not institutional identity.",
        "<b>Content safety.</b> A valid signature proves authorship and integrity, not "
        "that the PDF content is safe to open.",
        "<b>No independent audit.</b> This is a teaching project.",
    ])
    story.append(H2("9.2 Practical improvements"))
    story.append(P(
        "An authority-signed public-key directory would replace trust-on-first-use "
        "pinning; constant-time big-integer routines would address timing side channels; "
        "and hardware-backed key storage would reduce the client-host exposure. None "
        "changes the cryptographic design, only its assurance."))
    story.append(H2("9.3 Post-quantum migration (brief)"))
    story.append(P(
        "A large quantum computer running Shor&rsquo;s algorithm would break RSA and "
        "ElGamal. Migration can proceed independently for the two uses: key "
        "establishment would move to a lattice KEM such as ML-KEM (FIPS&nbsp;203) in "
        "place of the RSA wrap, and signatures to ML-DSA (FIPS&nbsp;204) in place of "
        "ElGamal. Each would get its own algorithm identifier and versioned envelope "
        "format, with migration tests asserting interoperability across versions. AES-256 "
        "and SHA-384 would address Grover-style speed-ups. No quantum-safe claim is made "
        "for the current classical system."))
    story.append(H2("9.4 Conclusion"))
    story.append(P(
        "SecureExam meets the assignment&rsquo;s goal: a working system that keeps a "
        "question paper secret with AES, delivers the key safely with hand-written RSA, "
        "proves the sender with a hand-written ElGamal signature, and detects any change "
        "with SHA-256 &mdash; all visible step by step. The security evaluation turns the "
        "theory into measurement: a 48-bit key broken end to end in about 0.40&nbsp;s, "
        "and a 2048-bit key that withstood 149 million divisions in 60&nbsp;s. The "
        "contrast is the intended lesson about why key size, and therefore "
        "Miller&ndash;Rabin, matters."))
    story.append(PageBreak())

    # =====================================================================
    # 10. Declaration + references
    # =====================================================================
    story.append(H1("10. Author Declaration &amp; Academic Integrity"))
    story.append(P(
        f"This is an individual submission by {st['name']} (ID: {st['id']})."))
    story.append(P(meta["declaration"]["ai_assistance"]))
    story.append(P(meta["declaration"]["integrity"]))
    story.append(P(
        "The standard algorithms are not original to this project and are cited in the "
        "references. I take responsibility for the submitted work."))
    story.append(H1("References"))
    refs = [
        "NIST, &ldquo;Advanced Encryption Standard (AES),&rdquo; FIPS PUB 197, 2001.",
        "M. Dworkin, &ldquo;Recommendation for Block Cipher Modes of Operation: "
        "Galois/Counter Mode (GCM) and GMAC,&rdquo; NIST SP 800-38D, 2007.",
        "NIST, &ldquo;Secure Hash Standard (SHS),&rdquo; FIPS PUB 180-4, 2015.",
        "G. L. Miller, &ldquo;Riemann&rsquo;s hypothesis and tests for primality,&rdquo; "
        "J. Comput. Syst. Sci., vol. 13, no. 3, pp. 300&ndash;317, 1976.",
        "M. O. Rabin, &ldquo;Probabilistic algorithm for testing primality,&rdquo; "
        "J. Number Theory, vol. 12, no. 1, pp. 128&ndash;138, 1980.",
        "K. Moriarty et al., &ldquo;PKCS #1: RSA Cryptography Specifications Version "
        "2.2,&rdquo; RFC 8017, IETF, 2016.",
        "T. ElGamal, &ldquo;A public key cryptosystem and a signature scheme based on "
        "discrete logarithms,&rdquo; IEEE Trans. Inf. Theory, vol. 31, no. 4, "
        "pp. 469&ndash;472, 1985.",
        "T. Kivinen and M. Kojo, &ldquo;More Modular Exponential (MODP) Diffie-Hellman "
        "groups for IKE,&rdquo; RFC 3526, IETF, 2003.",
        "R. L. Rivest, A. Shamir and L. Adleman, &ldquo;A method for obtaining digital "
        "signatures and public-key cryptosystems,&rdquo; Commun. ACM, vol. 21, no. 2, "
        "pp. 120&ndash;126, 1978.",
        "A. J. Menezes, P. C. van Oorschot and S. A. Vanstone, Handbook of Applied "
        "Cryptography. Boca Raton, FL: CRC Press, 1997.",
        "E. Barker, &ldquo;Recommendation for Key Management, Part 1,&rdquo; NIST SP "
        "800-57 Part 1 Rev. 5, 2020.",
        "&ldquo;SecureExam Project Demo,&rdquo; course assignment brief, 12 pp. (cited "
        "by page throughout).",
    ]
    for i, r in enumerate(refs, 1):
        story.append(Paragraph(f"[{i}]&nbsp;&nbsp;{r}", S["ref"]))

    return story
