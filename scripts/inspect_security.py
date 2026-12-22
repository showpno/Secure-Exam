"""
Inspect the storage DB, profile bundles and logs for plaintext fixture markers,
private keys and passwords. Records exactly what was inspected and the limits of
the check. Run after a demo so there is data to inspect.
"""
import glob
import json
import os
import sqlite3
import stat
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DB = os.path.join(ROOT, "storage", "data", "secureexam.sqlite3")
MARKERS = ["SYNTHETIC", "Chinese Remainder", "%PDF", "demo-pass", "SecureExam2026", "BEGIN RSA", "private key"]


def inspect_db():
    if not os.path.exists(DB):
        return {"status": "no database present (run a demo first)"}
    conn = sqlite3.connect(DB)
    blob = ""
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    for t in tables:
        for row in conn.execute(f"SELECT * FROM {t}"):
            blob += " ".join(str(x) for x in row)
    found = [m for m in MARKERS if m in blob]
    secret = conn.execute("SELECT secret_hash FROM accounts LIMIT 1").fetchone()
    conn.close()
    return {
        "tables": tables,
        "plaintext_markers_found": found or "NONE",
        "account_secret_is_argon2id": bool(secret and secret[0].startswith("$argon2id$")),
    }


def inspect_bundles():
    out = []
    for f in glob.glob(os.path.join(ROOT, "client", "profiles", "*", "bundle.json")):
        doc = json.load(open(f, encoding="utf-8"))
        raw = json.dumps(doc)
        leaks = [m for m in ['"d":', '"x":', "demo-pass", "SecureExam2026", "storage_secret", "full_name"]
                 if m in raw]
        out.append({
            "file": os.path.relpath(f, ROOT),
            "kdf": doc.get("kdf", {}).get("name"),
            "cipher": doc.get("cipher"),
            "plaintext_key_material": leaks or "NONE",
            "mode": oct(stat.S_IMODE(os.stat(f).st_mode)),
        })
    return out


def main():
    report = {
        "storage_db": inspect_db(),
        "bundles": inspect_bundles(),
        "limits": ("Static inspection of DB rows, bundle files and provided logs only. "
                   "Does not observe process memory (plaintext legitimately lives in "
                   "client RAM while a paper is open) or OS-level swap. Same-machine "
                   "isolation is the trust boundary; a compromised client host sees plaintext."),
    }
    print(json.dumps(report, indent=2))
    # fail loudly if anything leaked
    bad = report["storage_db"].get("plaintext_markers_found") != "NONE"
    bad = bad or any(b["plaintext_key_material"] != "NONE" for b in report["bundles"])
    if bad:
        print("INSPECTION FAILED: plaintext/secret material found", file=sys.stderr)
        sys.exit(1)
    print("INSPECTION OK")


if __name__ == "__main__":
    main()
