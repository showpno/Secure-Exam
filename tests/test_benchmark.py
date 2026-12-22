"""
Task 4 tests — the Semiprime Factorization Complexity Demonstration.

These exercise client/rsa_complexity_benchmark.py end to end on a FRESHLY
generated toy key (never a fixture of expected answers) and assert the real-key
benchmark stops at its time bound. We assert CORRECTNESS and STOP BEHAVIOUR,
never a specific wall-clock time (assignment p. 11 / brief).
"""
import pytest

from client.crypto.rsa import generate_rsa_keypair, fourblock_wrap
from client.crypto.aesgcm import new_aes_key, aes_gcm_encrypt
from client.rsa_complexity_benchmark import (
    factor_toy_semiprime, benchmark_2048_semiprime,
)


SYNTHETIC_PAPER = (
    b"%PDF-1.4\n% Synthetic SecureExam question paper (test fixture)\n"
    b"1. State and prove the Chinese Remainder Theorem.\n"
    b"2. Explain why 48-bit RSA is unsafe.\n%%EOF\n"
)


def _seal_for_test_controller():
    """Build exactly what the Attacker would intercept for a Test Controller record."""
    weak = generate_rsa_keypair(48, prime_bits=24)
    aes_key = new_aes_key()
    blocks = fourblock_wrap(aes_key, weak.public())
    box = aes_gcm_encrypt(aes_key, SYNTHETIC_PAPER, aad=b"")
    bundle = {"nonce": box.nonce, "ciphertext": box.ciphertext, "tag": box.tag, "aad": b""}
    return weak, aes_key, blocks, bundle


def test_toy_key_broken_end_to_end():
    # T-BENCH-TOY
    weak, aes_key, blocks, bundle = _seal_for_test_controller()
    res = factor_toy_semiprime(weak.n, weak.e, blocks, bundle)

    assert res.error is None, res.error
    assert res.factored is True
    # p and q are the real factors and multiply back to n
    assert res.p * res.q == weak.n
    # both are genuine prime factors (one of them is the smaller original prime)
    assert {res.p, res.q} == {weak.p, weak.q}
    # d derived by the attacker equals the real private exponent
    assert res.d == weak.d
    # recovered AES key equals the key the teacher actually sent
    assert bytes.fromhex(res.aes_key_hex) == aes_key
    # decrypted bytes are byte-identical to the original synthetic PDF
    assert res.paper_decrypted is True
    assert res.recovered_paper == SYNTHETIC_PAPER
    # a real, positive division count and timing were recorded
    assert res.divisions > 0
    assert res.total_seconds >= 0.0
    # Page-9 table row reflects the real outcome
    row = res.table_row()
    assert row["result"] == "Broken"
    assert row["n_size"] == "48 bits"


def test_real_key_benchmark_stops_at_bound():
    # T-BENCH-REAL: assert the STOP behaviour and result shape, not a timing.
    prod = generate_rsa_keypair(2048)
    res = benchmark_2048_semiprime(prod.n, time_limit_s=2.0)  # short bound for CI

    assert res.factored is False
    assert res.stopped_at_limit is True
    assert res.divisions > 0
    assert res.n_bits == 2048
    assert res.estimate_exponent == 1024
    assert "2^1024" in res.estimate_text
    row = res.table_row()
    assert row["result"] == "Secure"
    assert row["factored"].startswith("No, stopped at")


def test_real_key_benchmark_respects_cooperative_cancel():
    prod = generate_rsa_keypair(2048)
    # should_stop fires immediately after the first batch check
    res = benchmark_2048_semiprime(
        prod.n, time_limit_s=60.0, should_stop=lambda: True
    )
    assert res.factored is False
    assert res.stopped_at_limit is True


def test_toy_break_altered_block_reports_error_not_crash():
    import os
    from client.crypto.rsa import generate_rsa_keypair, fourblock_wrap
    from client.rsa_complexity_benchmark import factor_toy_semiprime
    pub = generate_rsa_keypair(48, prime_bits=24).public()
    blocks = fourblock_wrap(os.urandom(16), pub)
    blocks[2] = pub.n - 1                       # altered in transit
    res = factor_toy_semiprime(pub.n, pub.e, blocks,
                               {"nonce": os.urandom(12), "ciphertext": b"x" * 20,
                                "tag": os.urandom(16), "aad": b""})
    assert res.factored is True and res.paper_decrypted is False and res.error
