from __future__ import annotations

import os
import re
from pathlib import Path

from ..scanner.scanner import Scanner
from .frontmatter import parse_frontmatter, strip_frontmatter

MAX_SKILL_MD_BYTES = 1_000_000


def _valid_name(name):
    name = (name or "").strip()
    if not (1 < len(name) <= 80):
        return False
    return bool(re.match(r"^[A-Za-z0-9][A-Za-z0-9 _.-]*$", name))


def check_structure(skill_dir):
    results = []
    p = Path(skill_dir)
    skill_md = p / "SKILL.md"
    exists = skill_md.is_file() and not skill_md.is_symlink()
    results.append(("SKILL.md exists as a regular file", exists))

    has_fm = False
    name_ok = False
    desc_ok = False
    has_body = False
    readable = False
    if exists:
        try:
            if skill_md.stat().st_size <= MAX_SKILL_MD_BYTES:
                text = skill_md.read_text(encoding="utf-8-sig", errors="strict")
                readable = True
            else:
                text = ""
        except (OSError, UnicodeDecodeError):
            text = ""
    else:
        text = ""

    results.append((f"SKILL.md readable (<= {MAX_SKILL_MD_BYTES} bytes)", readable))
    if readable:
        fm = parse_frontmatter(text)
        has_fm = fm is not None
        name = fm.get("name") if fm else None
        if not name:
            match = re.search(r"^#\s+(.+)$", text, re.MULTILINE)
            name = match.group(1).strip() if match else None
        name_ok = _valid_name(name)
        desc = fm.get("description") if fm else None
        desc_ok = bool(desc and len(desc.strip()) >= 20)
        body = strip_frontmatter(text)
        fence = chr(96) * 3
        has_body = bool(
            fence in body
            or re.search(r"^##\s+Usage", body, re.MULTILINE)
            or re.search(r"^(?: {4}|\t)\S", body, re.MULTILINE)
        )

    results.append(("Valid frontmatter", has_fm))
    results.append(("Name present and reasonable", name_ok))
    results.append(("Description detailed (>=20 chars)", desc_ok))
    results.append(("Has code block or usage section", has_body))
    return results


def check_safety(skill_dir):
    """Compatibility helper returning the legacy normalized finding shape."""
    try:
        scanner = Scanner()
        found = scanner.scan(skill_dir)
    except Exception as exc:
        return [{
            "file": str(skill_dir),
            "line": 0,
            "label": "scan-incomplete",
            "severity": "CRITICAL",
            "message": f"scanner failed: {exc}",
        }]
    out = []
    for finding in found:
        try:
            rel = os.path.relpath(finding.file, skill_dir)
        except Exception:
            rel = finding.file
        out.append({
            "file": rel,
            "line": finding.line,
            "label": finding.rule_id,
            "severity": finding.severity.value,
            "message": finding.message,
        })
    for item in scanner.errors:
        out.append({
            "file": item.get("path", str(skill_dir)),
            "line": 0,
            "label": "scan-incomplete",
            "severity": "CRITICAL",
            "message": item.get("error", "scanner did not complete"),
        })
    return out
