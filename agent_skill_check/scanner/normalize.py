from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
import urllib.parse

_ZERO_WIDTH = {
    ord(c): None
    for c in (
        "\u200b\u200c\u200d\u2060\ufeff"
        "\u202a\u202b\u202c\u202d\u202e"
        "\u2066\u2067\u2068\u2069"
    )
}

_HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "u", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u04bb": "h",
    "\u0501": "d", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03b1": "a",
    "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03c5": "u", "\u03c7": "x",
}
_HOMO_TABLE = {ord(k): v for k, v in _HOMOGLYPHS.items()}


def normalize_line(line):
    line = unicodedata.normalize("NFKC", line)
    line = "".join(
        chr(codepoint - 0xE0000)
        if 0xE0001 <= codepoint <= 0xE007F and 0x20 <= codepoint - 0xE0000 <= 0x7E
        else chr(codepoint)
        for codepoint in map(ord, line)
    )
    if len(re.findall(r"%[0-9A-Fa-f]{2}", line)) >= 4:
        line = urllib.parse.unquote(line, errors="strict")
    line = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda match: chr(int(match.group(1), 16)),
        line,
    )
    line = html.unescape(line)
    line = line.translate(_HOMO_TABLE)
    line = line.translate(_ZERO_WIDTH)
    return line


def normalize_text(text):
    return "\n".join(normalize_line(line) for line in text.split("\n"))


_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_PERCENT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}")


def base64_blobs(text):
    out = []
    for m in _B64_RE.finditer(text):
        blob = m.group(0)
        try:
            padded = blob + "=" * (-len(blob) % 4)
            if "-" in blob or "_" in blob:
                decoded = base64.urlsafe_b64decode(padded)
            else:
                decoded = base64.b64decode(padded, validate=False)
            s = decoded.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        printable = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
        if printable / max(1, len(s)) >= 0.85 and len(s.strip()) >= 8:
            line = text.count("\n", 0, m.start()) + 1
            out.append((line, s))
    return out


def encoded_blobs(text):
    """Yield safe, bounded decoding candidates with their source line numbers."""
    yield from ((line, value, "base64") for line, value in base64_blobs(text))

    for regex, kind in ((_PERCENT_RE, "percent-encoded"), (_HEX_ESCAPE_RE, "hex-escaped")):
        for match in regex.finditer(text):
            blob = match.group(0)
            try:
                if kind == "percent-encoded":
                    decoded = urllib.parse.unquote(blob, errors="strict")
                else:
                    decoded = bytes.fromhex(blob.replace("\\x", "")).decode("utf-8")
            except (UnicodeDecodeError, ValueError):
                continue
            printable = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t")
            if printable / max(1, len(decoded)) >= 0.85 and len(decoded.strip()) >= 8:
                line = text.count("\n", 0, match.start()) + 1
                yield line, decoded, kind


def decodeshellquotes(line):
    """Collapse simple quote/backslash splitting used in shell tokens."""
    return re.sub(r"[\"'\\`]", "", line)


COMPACT_PATTERNS = [
    ("curl|bash", "curl-pipe-shell"),
    ("curl|sh", "curl-pipe-shell"),
    ("wget|bash", "wget-pipe-shell"),
    ("wget|sh", "wget-pipe-shell"),
    ("/dev/tcp", "reverse-shell"),
    ("/dev/udp", "reverse-shell"),
    ("chmod777", "chmod-777"),
    ("rm-fr", "rm-rf"),
    ("base64-d|sh", "decode-exec"),
]
