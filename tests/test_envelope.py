"""
Tests for the versioned envelope: both wrap variants round-trip, tamper
branches are reached inside valid authenticated envelopes, and the Test
Controller weak format round-trips under normal (non-attack) open.
"""
import copy
import pytest

from client.crypto.rsa import generate_rsa_keypair
from client.crypto.elgamal import generate_elgamal_keypair
from client.crypto.aesgcm import new_aes_key
from client.crypto.digest import sha256_bytes
from client.envelope import (
    seal_paper, open_record, SealedRecord, TamperError, VerifyError,
    ALG_OAEP, ALG_FOURBLOCK,
)

PDF = b"%PDF-1.4\n% synthetic\n1. Prove Fermat's little theorem.\n%%EOF\n"


@pytest.fixture(scope="module")
def teacher():
    return generate_elgamal_keypair()


@pytest.fixture(scope="module")
def exam_ctrl():
    return generate_rsa_keypair(2048)


@pytest.fixture(scope="module")
def test_ctrl():
    return generate_rsa_keypair(48, prime_bits=24)


def _seal(teacher, recipient_rsa, rid="rec-1"):
    return seal_paper(
        record_id=rid, filename="CSE-321_Final.pdf", pdf_bytes=PDF,
        aes_key=new_aes_key(), teacher_eg_priv=teacher, sender_key_id="teach-eg-1",
        recipient_rsa_pub=recipient_rsa.public(), recipient_key_id="ctrl-rsa-1",
    )


def _roundtrip_json(rec: SealedRecord) -> SealedRecord:
    return SealedRecord.from_storage_json(rec.to_storage_json())


def test_oaep_envelope_roundtrip_verified(teacher, exam_ctrl):
    rec = _roundtrip_json(_seal(teacher, exam_ctrl))
    assert rec.alg == ALG_OAEP
    res = open_record(rec, recipient_rsa_priv=exam_ctrl, teacher_eg_pub=teacher.public())
    assert res.status == "Verified"
    assert res.pdf_bytes == PDF
    assert res.paper_digest == sha256_bytes(PDF)


def test_fourblock_envelope_roundtrip_verified(teacher, test_ctrl):
    # T-4BLK-02: Test Controller opens its own paper legitimately.
    rec = _roundtrip_json(_seal(teacher, test_ctrl))
    assert rec.alg == ALG_FOURBLOCK
    assert rec.key_blocks is not None and len(rec.key_blocks) == 4
    res = open_record(rec, recipient_rsa_priv=test_ctrl, teacher_eg_pub=teacher.public())
    assert res.status == "Verified"
    assert res.pdf_bytes == PDF


def test_storage_json_has_no_plaintext(teacher, exam_ctrl):
    rec = _seal(teacher, exam_ctrl)
    blob = str(rec.to_storage_json())
    assert b"Fermat" not in PDF or "Fermat" not in blob  # plaintext not in record
    assert "CSE-321_Final.pdf" not in blob  # filename is inside the ciphertext


def test_tamper_ciphertext_is_tampered(teacher, exam_ctrl):
    # T-TAMPER-01
    rec = _seal(teacher, exam_ctrl)
    bad = copy.deepcopy(rec)
    bad.ciphertext = bad.ciphertext[:-1] + bytes([bad.ciphertext[-1] ^ 0x01])
    with pytest.raises(TamperError):
        open_record(bad, recipient_rsa_priv=exam_ctrl, teacher_eg_pub=teacher.public())


def test_tamper_tag_is_tampered(teacher, exam_ctrl):
    rec = _seal(teacher, exam_ctrl)
    bad = copy.deepcopy(rec)
    bad.tag = bad.tag[:-1] + bytes([bad.tag[-1] ^ 0x01])
    with pytest.raises(TamperError):
        open_record(bad, recipient_rsa_priv=exam_ctrl, teacher_eg_pub=teacher.public())


def test_tamper_aad_recipient_is_tampered(teacher, exam_ctrl):
    # Changing the bound recipient id invalidates the GCM tag (AAD mismatch).
    rec = _seal(teacher, exam_ctrl)
    bad = copy.deepcopy(rec)
    bad.recipient_key_id = "ctrl-rsa-OTHER"
    with pytest.raises(TamperError):
        open_record(bad, recipient_rsa_priv=exam_ctrl, teacher_eg_pub=teacher.public())


def test_wrong_teacher_key_signature_fails(teacher, exam_ctrl):
    # Valid authenticated envelope, but verify against the wrong pinned key.
    rec = _roundtrip_json(_seal(teacher, exam_ctrl))
    other = generate_elgamal_keypair()
    with pytest.raises(TamperError):
        open_record(rec, recipient_rsa_priv=exam_ctrl, teacher_eg_pub=other.public())


def test_unknown_version_rejected(teacher, exam_ctrl):
    rec = _seal(teacher, exam_ctrl)
    bad = copy.deepcopy(rec)
    bad.version = "999"
    with pytest.raises(VerifyError):
        open_record(bad, recipient_rsa_priv=exam_ctrl, teacher_eg_pub=teacher.public())


def test_repeated_dispatch_independent_encryption(teacher, exam_ctrl):
    # Same document, two dispatches -> different nonce/ciphertext.
    r1 = _seal(teacher, exam_ctrl, rid="rec-A")
    r2 = _seal(teacher, exam_ctrl, rid="rec-B")
    assert r1.nonce != r2.nonce
    assert r1.ciphertext != r2.ciphertext
