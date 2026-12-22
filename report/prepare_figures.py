"""
Prepare report figure assets from the raw evidence screenshots: crop tall
captures to the relevant state so text stays legible when placed in the PDF.
Outputs report/assets/fig_*.png. Idempotent.
"""
import os
from PIL import Image

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SHOTS = os.path.join(ROOT, "evidence", "screenshots")
ASSETS = os.path.join(ROOT, "report", "assets")
os.makedirs(ASSETS, exist_ok=True)


def save(src, dst, box=None):
    im = Image.open(os.path.join(SHOTS, src)).convert("RGB")
    if box:
        im = im.crop(box)
    out = os.path.join(ASSETS, dst)
    im.save(out)
    return out, im.size


def main():
    results = {}
    # full-height-friendly screens: keep whole
    for src, dst in [("01_register.png", "fig_register.png"),
                     ("09_login.png", "fig_login.png"),
                     ("02_dispatch.png", "fig_dispatch.png"),
                     ("03_inbox.png", "fig_inbox.png"),
                     ("04_blocked.png", "fig_blocked.png"),
                     ("08_paper.png", "fig_paper.png")]:
        results[dst] = save(src, dst)[1]
    # Crop boxes below are measured on the final evidence capture (panel borders
    # detected at 2x device scale); re-measure if the screenshots are recaptured.
    # attacker interception: crop top (masthead + lead + intercept #1)
    results["fig_attacker.png"] = save("05_attacker.png", "fig_attacker.png",
                                       (0, 0, 2880, 1456))[1]
    # toy-key break: crop the weak intercept title + result grid + download
    results["fig_break.png"] = save("06_break.png", "fig_break.png",
                                    (0, 1456, 2880, 3204))[1]
    # real-key benchmark result grid (Intercept #1 after running)
    results["fig_realbench.png"] = save("07_table.png", "fig_realbench.png",
                                        (0, 754, 2880, 1820))[1]
    # Page-9 comparison table
    results["fig_table.png"] = save("07_table.png", "fig_table.png",
                                   (0, 4992, 2880, 5696))[1]
    # responsive mobile attacker (narrow) for the UX section
    # (top of the page: masthead, lead and the first intercept, legible in print)
    results["fig_mobile.png"] = save("attacker_mobile.png", "fig_mobile.png",
                                     (0, 0, 780, 1900))[1]
    for k, v in results.items():
        print(k, v)


if __name__ == "__main__":
    main()
