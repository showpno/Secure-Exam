"""
Demo helper: simulate an attacker modifying a sealed record AT REST, so the
examiner can watch the controller's inbox switch to "Tampered" and see every
release (open, download, direct URL) blocked.

It flips one bit of the stored AES-GCM ciphertext of one record in the storage
database. Nothing is decrypted and no key is touched; it only edits ciphertext.

Usage (from the project root, while or after the services run):
    python scripts/tamper_record.py                 # newest paper to an Exam Controller
    python scripts/tamper_record.py --to testctl    # newest record to testctl
    python scripts/tamper_record.py rec-0123456789ab
    python scripts/tamper_record.py --list          # show record ids only

The database path follows SECUREEXAM_DB, default storage/data/secureexam.sqlite3.
"""
import argparse
import json
import os
import sqlite3
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DB = os.environ.get("SECUREEXAM_DB", os.path.join(ROOT, "storage", "data", "secureexam.sqlite3"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("record_id", nargs="?", help="record to modify (default: newest)")
    ap.add_argument("--to", help="recipient login (default: any Exam Controller)")
    ap.add_argument("--list", action="store_true", help="list record ids and recipients, change nothing")
    args = ap.parse_args()

    if not os.path.exists(DB):
        print(f"No database at {DB}. Start the services and dispatch a paper first.")
        return 1
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    if args.list:
        for r in conn.execute("SELECT record_id, recipient_login, created_at FROM records ORDER BY created_at"):
            print(r["record_id"], "->", r["recipient_login"])
        return 0
    if args.record_id:
        row = conn.execute("SELECT record_id, sealed_json FROM records WHERE record_id=?",
                           (args.record_id,)).fetchone()
    elif args.to:
        row = conn.execute("SELECT record_id, sealed_json FROM records WHERE recipient_login=? "
                           "ORDER BY created_at DESC LIMIT 1", (args.to,)).fetchone()
    else:
        row = conn.execute("SELECT r.record_id, r.sealed_json FROM records r JOIN accounts a "
                           "ON a.login = r.recipient_login WHERE a.role = 'exam_controller' "
                           "ORDER BY r.created_at DESC LIMIT 1").fetchone()
    if row is None:
        print("No matching record. Use --list to see record ids.")
        return 1
    sealed = json.loads(row["sealed_json"])
    ct = bytearray.fromhex(sealed["ciphertext_hex"])
    ct[len(ct) // 2] ^= 0x01
    sealed["ciphertext_hex"] = ct.hex()
    conn.execute("UPDATE records SET sealed_json=? WHERE record_id=?", (json.dumps(sealed), row["record_id"]))
    conn.commit()
    conn.close()
    print(f"Flipped one ciphertext bit in {row['record_id']}. Reload the controller inbox: it now shows Tampered.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
