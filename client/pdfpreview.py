"""
client/pdfpreview.py — best-effort, read-only text preview of a PDF, in memory.

Used to show a decrypted paper ON SCREEN (Screen 3 after verification, Screen 4
after a successful break) without writing anything to disk and without handing
the bytes to an embedded PDF viewer (the CSP forbids frames). It never executes
PDF content: it only scans content streams for literal text-showing operators
(`(...) Tj` and `[...] TJ`), inflating FlateDecode streams with a size bound.
Anything it cannot read is simply omitted; the preview is plain text and is
HTML-escaped by the template.
"""

from __future__ import annotations

import re
import zlib

# "(" and "[" are excluded inside the match so a failed attempt never rescans.
_TJ_RE = re.compile(rb"\((?:\\.|[^\\()])*\)\s*Tj|\[[^\[\]]*\]\s*TJ", re.S)
_LIT_RE = re.compile(rb"\((?:\\.|[^\\()])*\)", re.S)
_MAX_INFLATE = 256 * 1024        # per stream
_MAX_STREAMS = 400               # per document
_MAX_HEADER = 2000
_ESC = {b"n": "\n", b"r": "", b"t": " ", b"b": "", b"f": "", b"(": "(", b")": ")", b"\\": "\\"}


def _unescape(lit: bytes) -> str:
    body = lit[1:-1]
    out, i = [], 0
    while i < len(body):
        c = body[i:i + 1]
        if c == b"\\" and i + 1 < len(body):
            nxt = body[i + 1:i + 2]
            if nxt in _ESC:
                out.append(_ESC[nxt]); i += 2; continue
            m = re.match(rb"[0-7]{1,3}", body[i + 1:i + 4])
            if m:
                out.append(chr(int(m.group(0), 8) & 0xFF)); i += 1 + len(m.group(0)); continue
            out.append(nxt.decode("latin-1")); i += 2; continue
        out.append(c.decode("latin-1")); i += 1
    return "".join(out)


def _inflate(data: bytes) -> bytes | None:
    try:
        d = zlib.decompressobj()
        out = d.decompress(data, _MAX_INFLATE)
        return out
    except zlib.error:
        return None


def _streams(pdf: bytes):
    """Yield (dictionary, data) for each stream in one forward pass. Plain
    find() keeps the cost linear, so a multi-megabyte paper opens promptly."""
    pos = 0
    for _ in range(_MAX_STREAMS):
        start = pdf.find(b"stream", pos)
        if start < 0:
            return
        end = pdf.find(b"endstream", start + 6)
        if end < 0:
            return
        header = pdf[max(0, start - _MAX_HEADER):start]
        header = header[header.rfind(b" obj") + 1:]
        data_start = start + 6
        if pdf[data_start:data_start + 2] == b"\r\n":
            data_start += 2
        elif pdf[data_start:data_start + 1] == b"\n":
            data_start += 1
        yield header, pdf[data_start:end]
        pos = end + 9


def pdf_text_preview(pdf: bytes, limit: int = 1500) -> str:
    """Return up to `limit` characters of visible text, or '' if none is found."""
    if not pdf or pdf[:5] != b"%PDF-":
        return ""
    chunks: list[str] = []
    total = 0
    for header, data in _streams(pdf):
        if b"FlateDecode" in header:
            data = _inflate(data)
            if data is None:
                continue
        elif b"/Filter" in header:
            continue  # other filters (images, fonts): not text we can read
        data = data[:_MAX_INFLATE]
        if b"BT" not in data:
            continue  # not page text
        for op in _TJ_RE.finditer(data):
            line = "".join(_unescape(l) for l in _LIT_RE.findall(op.group(0)))
            line = "".join(ch for ch in line if ch == "\n" or ch.isprintable())
            if line.strip():
                chunks.append(line)
                total += len(line)
            if total >= limit:
                break
        if total >= limit:
            break
    text = "\n".join(chunks)
    return text[:limit]
