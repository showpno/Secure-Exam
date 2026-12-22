"""
Build Instructor_User_Guide.html (repository root) from docs/guide_template.html,
embedding the captured screenshots so the page is one self-contained file.
Run after scripts/capture_evidence.py, report/prepare_figures.py and
scripts/build_manifest.py (which records the test count):
    python scripts/build_guide.py
"""
import base64
import io
import json
import os
import re

from PIL import Image

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ASSETS = os.path.join(ROOT, "report", "assets")
SIDE = (400, 2480)     # page column at 2x scale; trims the empty margins


def picture(name: str) -> str:
    im = Image.open(os.path.join(ASSETS, f"fig_{name}.png")).convert("RGB")
    bottom = 1500 if name == "login" else 1060 if name == "blocked" else 1360 if name == "inbox" else im.height
    im = im.crop((SIDE[0], 0, SIDE[1], bottom))
    im = im.resize((1300, round(im.height * 1300 / im.width)), Image.LANCZOS)
    buf = io.BytesIO()
    im.quantize(128, dither=Image.Dither.NONE).save(buf, "PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def main():
    with open(os.path.join(ROOT, "docs", "guide_template.html"), encoding="utf-8") as f:
        html = f.read()
    with open(os.path.join(ROOT, "evidence", "manifest.json"), encoding="utf-8") as f:
        tests = re.search(r'"(?:total_)?passed":\s*(\d+)', f.read()).group(1)
    html = html.replace("{{TESTS}}", tests)
    html = re.sub(r"\{\{IMG:(\w+)\}\}", lambda m: picture(m.group(1)), html)
    out = os.path.join(ROOT, "Instructor_User_Guide.html")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    print("built", out, os.path.getsize(out) // 1024, "KB;", tests, "tests")


if __name__ == "__main__":
    main()
