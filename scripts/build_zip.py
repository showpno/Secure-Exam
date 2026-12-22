"""
Build SecureExam_Submission.zip: the committed source tree, the report PDF
(built separately, not tracked in git), and freshly seeded demo accounts in their normal runtime locations. Everything else
(.venv, caches, logs, your own local accounts) is left out.

    python report/build_report.py && python scripts/build_zip.py
"""
import os
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "SecureExam_Submission.zip")
PDF = "report/SecureExam_Report.pdf"
PRIVATE = re.compile(rb"/ho[m]e/[a-z]|/tm[p]/claude|/roo[t]/|[\w.]+@cse\.|[\w.]+@gmail\.")


def run(*cmd, **kw):
    subprocess.run(cmd, cwd=ROOT, check=True, **kw)


def main() -> int:
    if subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip():
        print("ERROR: commit your changes first; the ZIP is built from the committed tree.")
        return 1
    if not os.path.exists(os.path.join(ROOT, PDF)):
        print("ERROR: build the report first: python report/build_report.py")
        return 1
    run("git", "archive", "--format=zip", "--prefix=SecureExam/", "-o", OUT, "HEAD")
    with tempfile.TemporaryDirectory() as tmp:
        db = os.path.join(tmp, "data", "secureexam.sqlite3")
        profiles = os.path.join(tmp, "profiles")
        run(sys.executable, "scripts/reset_demo.py", stdout=subprocess.DEVNULL, env=dict(
            os.environ, SECUREEXAM_DB=db, SECUREEXAM_PROFILES=profiles,
            SECUREEXAM_CLIENT_PORT="1", SECUREEXAM_STORAGE_PORT="1"))
        files = [(os.path.join(ROOT, PDF), PDF), (db, "storage/data/secureexam.sqlite3")]
        for folder, _, names in os.walk(profiles):
            for name in names:
                path = os.path.join(folder, name)
                files.append((path, "client/profiles/" + os.path.relpath(path, profiles).replace(os.sep, "/")))
        with zipfile.ZipFile(OUT, "a", zipfile.ZIP_DEFLATED) as z:
            for path, name in sorted(files, key=lambda f: f[1]):
                info = zipfile.ZipInfo.from_file(path, "SecureExam/" + name)
                info.external_attr = (0o100600 if name != PDF else 0o100644) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                with open(path, "rb") as f:
                    z.writestr(info, f.read())
    with zipfile.ZipFile(OUT) as z:
        for name in z.namelist():
            if re.search(r"\.venv/|__pycache__|\.pytest_cache|\.log$|\.pyc$|-wal$|-shm$", name):
                print("ERROR: unwanted file in ZIP:", name)
                return 1
            if PRIVATE.search(z.read(name)):
                print("ERROR: personal path or email inside:", name)
                return 1
        print(f"built {OUT} ({os.path.getsize(OUT) // 1024} KB, {len(z.namelist())} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
