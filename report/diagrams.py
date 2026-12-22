"""
Vector diagrams for the SecureExam report, drawn from the actual architecture.
Each function returns a ReportLab Flowable (a Drawing) sized to the text width.
Colours match the application's design system.
"""
from reportlab.graphics.shapes import (
    Drawing, Rect, String, Line, PolyLine, Polygon, Group,
)
from reportlab.lib.colors import HexColor, white
from reportlab.lib.units import mm

PAPER = HexColor("#F7F6F1")
INK = HexColor("#142C37")
TEAL = HexColor("#075D55")
OXBLOOD = HexColor("#922D35")
RULE = HexColor("#D8D5CC")
TEALTINT = HexColor("#E6EFEC")
PAPER2 = white
MUTED = HexColor("#54606A")

SANS = "Helvetica"
SANS_B = "Helvetica-Bold"
MONO = "Courier"


def _box(g, x, y, w, h, title, lines, fill=PAPER2, stroke=RULE, title_col=INK,
         accent=None):
    g.add(Rect(x, y, w, h, fillColor=fill, strokeColor=stroke, strokeWidth=1))
    if accent:
        g.add(Rect(x, y, 4, h, fillColor=accent, strokeColor=accent))
    g.add(String(x + 10, y + h - 16, title, fontName=SANS_B, fontSize=9.5,
                 fillColor=title_col))
    ty = y + h - 30
    for ln in lines:
        g.add(String(x + 10, ty, ln, fontName=SANS, fontSize=7.8, fillColor=MUTED))
        ty -= 11
    return g


def _arrow(g, x1, y1, x2, y2, label=None, col=TEAL):
    g.add(Line(x1, y1, x2, y2, strokeColor=col, strokeWidth=1.4))
    # arrowhead
    import math
    ang = math.atan2(y2 - y1, x2 - x1)
    L = 6
    g.add(Polygon([x2, y2,
                   x2 - L * math.cos(ang - 0.4), y2 - L * math.sin(ang - 0.4),
                   x2 - L * math.cos(ang + 0.4), y2 - L * math.sin(ang + 0.4)],
                  fillColor=col, strokeColor=col))
    if label:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        g.add(String(mx, my + 4, label, fontName=SANS, fontSize=7, fillColor=col,
                     textAnchor="middle"))


def trust_boundary(width=440, height=215):
    d = Drawing(width, height)
    g = Group()
    bw = 163
    rx = width - 8 - bw            # left edge of the right box
    # client box (left), storage box (right)
    _box(g, 8, 40, bw, 150, "LOCAL CLIENT  (5001)", [
        "Plaintext PDFs (memory only)",
        "Hand-written crypto module",
        "Private-key bundle (Argon2id)",
        "Attacker 'Try to break' engine",
    ], accent=TEAL)
    _box(g, rx, 40, bw, 150, "STORAGE SERVICE  (5002)", [
        "Public keys only",
        "Sealed records (ciphertext)",
        "No plaintext endpoint",
        "Server-side Attacker allowlist",
    ], accent=OXBLOOD)
    # trust boundary dashed line
    g.add(PolyLine([width/2, 20, width/2, 200], strokeColor=MUTED, strokeWidth=0.8,
                   strokeDashArray=[3, 3]))
    g.add(String(width/2, 206, "trust boundary", fontName=SANS, fontSize=7,
                 fillColor=MUTED, textAnchor="middle"))
    le, re = 8 + bw, rx           # inner edges, channel between the boxes
    _arrow(g, le, 138, re, 138, None)
    g.add(String(width/2, 152, "sealed", fontName=SANS_B, fontSize=7,
                 fillColor=TEAL, textAnchor="middle"))
    g.add(String(width/2, 144, "envelope only", fontName=SANS_B, fontSize=7,
                 fillColor=TEAL, textAnchor="middle"))
    _arrow(g, re, 96, le, 96, None)
    g.add(String(width/2, 84, "public keys /", fontName=SANS, fontSize=7,
                 fillColor=MUTED, textAnchor="middle"))
    g.add(String(width/2, 76, "sealed records", fontName=SANS, fontSize=7,
                 fillColor=MUTED, textAnchor="middle"))
    g.add(String(8, 24, "Plaintext, AES key and unlock phrase never cross the boundary.",
                 fontName=SANS, fontSize=7.5, fillColor=INK))
    d.add(g)
    return d


def dispatch_sequence(width=440, height=300):
    d = Drawing(width, height)
    g = Group()
    lanes = ["Teacher", "Client crypto", "Storage", "Controller"]
    n = len(lanes)
    lane_w = width / n
    top = height - 24
    for i, name in enumerate(lanes):
        x = i * lane_w + lane_w / 2
        g.add(String(x, top + 6, name, fontName=SANS_B, fontSize=8, fillColor=INK,
                     textAnchor="middle"))
        g.add(Line(x, 20, x, top, strokeColor=RULE, strokeWidth=0.8,
                   strokeDashArray=[2, 2]))
    def step(y, frm, to, label, col=TEAL):
        x1 = frm * lane_w + lane_w / 2
        x2 = to * lane_w + lane_w / 2
        _arrow(g, x1, y, x2, y, None, col)
        mx = (x1 + x2) / 2
        g.add(String(mx, y + 4, label, fontName=SANS, fontSize=6.8, fillColor=col,
                     textAnchor="middle"))
    y = top - 20
    rows = [
        (0, 1, "select PDF", TEAL),
        (1, 1, "SHA-256 + ElGamal sign", MUTED),
        (1, 1, "AES-GCM encrypt + RSA wrap", MUTED),
        (1, 2, "store sealed record", TEAL),
        (2, 1, "pull record (controller)", TEAL),
        (1, 1, "RSA-CRT unwrap + GCM verify", MUTED),
        (1, 1, "recompute digest + verify sig", MUTED),
        (1, 3, "Verified / Tampered", OXBLOOD),
    ]
    for frm, to, label, col in rows:
        if frm == to:
            # self-step: small loop label on the lane
            x = frm * lane_w + lane_w / 2
            g.add(Rect(x - 70, y - 6, 140, 12, fillColor=TEALTINT, strokeColor=RULE))
            g.add(String(x, y - 2, label, fontName=SANS, fontSize=6.8, fillColor=INK,
                         textAnchor="middle"))
        else:
            step(y, frm, to, label, col)
        y -= 30
    d.add(g)
    return d


def key_lifecycle(width=440, height=120):
    d = Drawing(width, height)
    g = Group()
    stages = ["Generate\n(Miller-Rabin)", "Encrypt bundle\n(Argon2id)",
              "Publish\npublic key", "Pin identity\n+ version", "Verify\n(stop on change)"]
    bw = 74
    gap = (width - bw * len(stages)) / (len(stages) - 1)
    y = 40
    for i, s in enumerate(stages):
        x = i * (bw + gap)
        g.add(Rect(x, y, bw, 44, fillColor=PAPER2, strokeColor=TEAL, strokeWidth=1))
        for j, ln in enumerate(s.split("\n")):
            g.add(String(x + bw/2, y + 28 - j*12, ln, fontName=SANS, fontSize=7,
                         fillColor=INK, textAnchor="middle"))
        if i < len(stages) - 1:
            _arrow(g, x + bw, y + 22, x + bw + gap, y + 22)
    g.add(String(0, 14, "Private keys never leave the client; only public keys and "
                 "fingerprints are published and pinned.",
                 fontName=SANS, fontSize=7.5, fillColor=MUTED))
    d.add(g)
    return d


def envelope_formats(width=440, height=250):
    d = Drawing(width, height)
    g = Group()
    # left: production OAEP; right: weak four-block
    def stack(x, title, rows, accent):
        g.add(String(x, height - 14, title, fontName=SANS_B, fontSize=8.5,
                     fillColor=accent))
        yy = height - 30
        for label, sub in rows:
            g.add(Rect(x, yy - 20, 195, 22, fillColor=PAPER2, strokeColor=RULE))
            g.add(Rect(x, yy - 20, 3, 22, fillColor=accent, strokeColor=accent))
            g.add(String(x + 9, yy - 7, label, fontName=SANS_B, fontSize=7.3, fillColor=INK))
            g.add(String(x + 9, yy - 16, sub, fontName=MONO, fontSize=6.3, fillColor=MUTED))
            yy -= 26
    stack(6, "Production envelope (OAEP)", [
        ("header (AAD)", "rid,v,alg,skid,rkid"),
        ("nonce", "12 B GCM nonce"),
        ("ciphertext", "AES-128-GCM(inner)"),
        ("tag", "16 B GCM tag"),
        ("wrapped_key", "RSA-OAEP(SHA-256) over 2048-bit n"),
        ("dispatch_sig", "ElGamal over context"),
    ], TEAL)
    stack(width - 201, "Weak evaluation envelope", [
        ("header (AAD)", "rid,v,alg,skid,rkid"),
        ("nonce", "12 B GCM nonce"),
        ("ciphertext", "AES-128-GCM(inner)"),
        ("tag", "16 B GCM tag"),
        ("key_blocks", "c_i = m_i^e mod n (4x 4 B, 48-bit n)"),
        ("dispatch_sig", "ElGamal over context"),
    ], OXBLOOD)
    g.add(String(6, 8, "Inner payload {filename, pdf, digest, signature} is inside the "
                 "authenticated ciphertext.", fontName=SANS, fontSize=7, fillColor=MUTED))
    d.add(g)
    return d


def complexity_chart(width=440, height=150):
    """Log-scale bar impression of search space: 2^24 vs 2^1024 divisions."""
    d = Drawing(width, height)
    g = Group()
    g.add(String(0, height - 12, "Trial-division search space (log scale, exponent of 2)",
                 fontName=SANS_B, fontSize=8, fillColor=INK))
    base_y = 26
    max_exp = 1024
    bar_max = width - 120
    data = [("48-bit test key  (sqrt n = 2^24)", 24, OXBLOOD, "7,977,050 done, broken in 0.40 s"),
            ("2048-bit real key (sqrt n = 2^1024)", 1024, TEAL, "149,250,000 done in 60.00 s, not factored")]
    y = height - 40
    for label, exp, col, note in data:
        w = max(6, bar_max * (exp / max_exp))
        g.add(String(0, y + 2, label, fontName=SANS, fontSize=7.3, fillColor=INK))
        g.add(Rect(0, y - 16, w, 10, fillColor=col, strokeColor=col))
        g.add(String(w + 6, y - 15, f"2^{exp}", fontName=MONO, fontSize=7, fillColor=col))
        g.add(String(0, y - 27, note, fontName=SANS, fontSize=6.6, fillColor=MUTED))
        y -= 48
    d.add(g)
    return d
