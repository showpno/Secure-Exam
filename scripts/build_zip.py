"""
Build SecureExam_Submission.zip: the committed source tree and freshly seeded
demo accounts in their normal runtime locations. The report PDF (handed in
separately), docs/viva.md, docs/milestone-notes.md, STATUS.md, .venv, caches, logs and your own local accounts are
left out.

    python scripts/build_zip.py
"""
import os
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "SecureExam_Submission.zip")
PRIVATE = re.compile(rb"/ho[m]e/[a-z]|/tm[p]/claude|/roo[t]/|[\w.]+@cse\.|[\w.]+@gmail\.")


def run(*cmd, **kw):
    subprocess.run(cmd, cwd=ROOT, check=True, **kw)


def main() -> int:
    if subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip():
        print("ERROR: commit your changes first; the ZIP is built from the committed tree.")
        return 1
    run("git", "archive", "--format=zip", "--prefix=SecureExam/", "-o", OUT, "HEAD",
        "--", ".", ":(exclude)docs/viva.md", ":(exclude)docs/milestone-notes.md", ":(exclude)STATUS.md",
        ":(exclude)report/SecureExam_Report.pdf")
    with tempfile.TemporaryDirectory() as tmp:
        db = os.path.join(tmp, "data", "secureexam.sqlite3")
        profiles = os.path.join(tmp, "profiles")
        run(sys.executable, "scripts/reset_demo.py", stdout=subprocess.DEVNULL, env=dict(
            os.environ, SECUREEXAM_DB=db, SECUREEXAM_PROFILES=profiles,
            SECUREEXAM_CLIENT_PORT="1", SECUREEXAM_STORAGE_PORT="1"))
        files = [(db, "storage/data/secureexam.sqlite3")]
        for folder, _, names in os.walk(profiles):
            for name in names:
                path = os.path.join(folder, name)
                files.append((path, "client/profiles/" + os.path.relpath(path, profiles).replace(os.sep, "/")))
        with zipfile.ZipFile(OUT, "a", zipfile.ZIP_DEFLATED) as z:
            for path, name in sorted(files, key=lambda f: f[1]):
                info = zipfile.ZipInfo.from_file(path, "SecureExam/" + name)
                info.external_attr = 0o100600 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                with open(path, "rb") as f:
                    z.writestr(info, f.read())
    with zipfile.ZipFile(OUT) as z:
        for name in z.namelist():
            if re.search(r"viva\.md$|milestone-notes\.md$|STATUS\.md$|SecureExam_Report\.pdf$|\.venv/|__pycache__|\.pytest_cache|\.log$|\.pyc$|-wal$|-shm$", name):
                print("ERROR: unwanted file in ZIP:", name)
                return 1
            if PRIVATE.search(z.read(name)):
                print("ERROR: personal path or email inside:", name)
                return 1
        print(f"built {OUT} ({os.path.getsize(OUT) // 1024} KB, {len(z.namelist())} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
