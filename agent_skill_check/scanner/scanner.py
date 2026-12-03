from __future__ import annotations

import fnmatch
import json
import os
import re
from pathlib import Path

from . import mcp
from ..redact import redact_secrets
from .finding import Finding
from .normalize import COMPACT_PATTERNS, decodeshellquotes, encoded_blobs, normalize_text
from .rules import load_rules
from .shell import analyze_shell

SCAN_EXTS = {
    ".md", ".markdown", ".sh", ".bash", ".py", ".js", ".ts", ".jsx", ".tsx",
    ".mjs", ".cjs", ".yaml", ".yml", ".json", ".toml", ".txt",
}
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".idea", ".vscode", "dist", "build", ".mypy_cache", ".pytest_cache",
}
DEFAULT_MAX_FILE_SIZE = 1_000_000


def _target_matches(rule, filename):
    for t in rule.targets:
        if t == "*":
            return True
        if fnmatch.fnmatch(filename, t):
            return True
    return False


def _is_link_like(path):
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


class Scanner:
    def __init__(self, rules=None, max_files=500, max_findings_per_file=200,
                 ignore=None, max_file_size=DEFAULT_MAX_FILE_SIZE, deobfuscate=True):
        self.rules = rules if rules is not None else load_rules()
        self.max_files = max_files
        self.max_findings_per_file = max_findings_per_file
        self.ignore = set(ignore or [])
        self.max_file_size = max_file_size
        self.deobfuscate = deobfuscate
        self.skipped_large = []
        self.errors = []
        self._rules_by_id = {r.id: r for r in self.rules}

    def _already(self, findings, rule_id, line):
        return any(f.rule_id == rule_id and f.line == line for f in findings)

    @staticmethod
    def _deduplicate(findings):
        unique = []
        seen = set()
        for finding in findings:
            key = (finding.rule_id, finding.line)
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        return unique

    def _scan_text(self, text, file_path, note=""):
        findings = []
        name = Path(file_path).name
        for rule in self.rules:
            if rule.id in self.ignore:
                continue
            if not _target_matches(rule, name):
                continue
            for pattern in rule._compiled:
                for m in pattern.finditer(text):
                    line = text.count("\n", 0, m.start()) + 1
                    line_start = text.rfind("\n", 0, m.start()) + 1
                    col = m.start() - line_start + 1
                    snippet = redact_secrets(
                        text[max(0, m.start() - 24):m.end() + 24].replace("\n", " ")
                    )
                    msg = rule.message + ((" " + note) if note else "")
                    findings.append(
                        Finding(rule.id, rule.severity, msg, str(file_path), line, col,
                                snippet, rule.recommendation)
                    )
                    if len(findings) >= self.max_findings_per_file:
                        return self._deduplicate(findings)
        return self._deduplicate(findings)

    def _scan_content(self, text, file_path):
        findings = []
        name = Path(file_path).name
        lower = name.lower()
        if lower in mcp.MCP_MANIFEST_NAMES or (lower.endswith(".json") and mcp.looks_like_mcp(text)):
            try:
                data = json.loads(text)
                findings.extend(mcp.analyze(data, text, file_path=str(file_path)))
            except json.JSONDecodeError as exc:
                self.errors.append({
                    "path": str(file_path),
                    "error": f"MCP-like JSON is invalid: {exc}",
                })
            except RecursionError:
                self.errors.append({
                    "path": str(file_path),
                    "error": "MCP-like JSON nesting exceeds the parser limit",
                })

        findings.extend(self._scan_text(text, file_path))

        normalized = normalize_text(text)
        if normalized != text:
            for f in self._scan_text(normalized, file_path, note="(homoglyph-normalized)"):
                if not self._already(findings, f.rule_id, f.line):
                    findings.append(f)

        self._scan_shell_signals(normalized, file_path, findings)

        dequoted = "\n".join(decodeshellquotes(line) for line in normalized.split("\n"))
        if dequoted != normalized:
            for f in self._scan_text(
                dequoted, file_path, note="(quote-split-normalized)"
            ):
                if not self._already(findings, f.rule_id, f.line):
                    findings.append(f)

        for blob_line, decoded, encoding in encoded_blobs(text):
            decoded_normalized = normalize_text(decoded)
            decoded_findings = self._scan_text(
                decoded_normalized, file_path, note=f"(decoded {encoding})"
            )
            self._scan_shell_signals(
                decoded_normalized, file_path, decoded_findings, line_override=blob_line
            )
            for f in decoded_findings:
                f.line = blob_line
                f.file = str(file_path)
                if not self._already(findings, f.rule_id, blob_line):
                    findings.append(f)

        if self.deobfuscate:
            for line_no, line in enumerate(normalized.split("\n"), start=1):
                squashed = "".join(decodeshellquotes(line).split())
                if squashed == line:
                    continue
                for pat, rule_id in COMPACT_PATTERNS:
                    if pat not in squashed:
                        continue
                    if self._already(findings, rule_id, line_no):
                        continue
                    rule = self._rules_by_id.get(rule_id)
                    if rule is None or rule_id in self.ignore:
                        continue
                    findings.append(
                        Finding(rule_id, rule.severity, rule.message + " (obfuscated spacing)",
                                str(file_path), line_no, 1, squashed[:60], rule.recommendation)
                    )
                    if len(findings) >= self.max_findings_per_file:
                        break

                if len(findings) < self.max_findings_per_file and not self._already(
                    findings, "rm-root", line_no
                ):
                    if re.search(r"\brm-(?:rf|fr)(?:--[\w-]+)?(?:/|~)(?:\s|$)", squashed):
                        rule = self._rules_by_id.get("rm-root")
                        if (
                            rule is not None
                            and rule.id not in self.ignore
                            and _target_matches(rule, name)
                        ):
                            findings.append(
                                Finding(
                                    rule.id, rule.severity, rule.message + " (obfuscated spacing)",
                                    str(file_path), line_no, 1, squashed[:60], rule.recommendation,
                                )
                            )

        return self._deduplicate(findings)

    def _scan_shell_signals(self, text, file_path, findings, line_override=None):
        for signal in analyze_shell(text):
            if len(findings) >= self.max_findings_per_file:
                break
            if signal.rule_id in self.ignore:
                continue
            rule = self._rules_by_id.get(signal.rule_id)
            if rule is None or not _target_matches(rule, Path(file_path).name):
                continue
            line = line_override if line_override is not None else signal.line
            if self._already(findings, signal.rule_id, line):
                continue
            findings.append(
                Finding(
                    rule.id, rule.severity, rule.message + " (shell-chain analysis)",
                    str(file_path), line, signal.column, signal.snippet, rule.recommendation,
                )
            )

    def scan_text(self, text, filename="SKILL.md"):
        """Scan in-memory text without writing the untrusted payload to disk."""
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        return self._scan_content(text, filename)

    def scan_file(self, path):
        if _is_link_like(path):
            self.errors.append({"path": str(path), "error": "symlink or junction skipped"})
            return []
        try:
            size = path.stat().st_size
        except OSError as exc:
            self.errors.append({"path": str(path), "error": str(exc)})
            return []
        if size > self.max_file_size:
            self.skipped_large.append(str(path))
            self.errors.append({
                "path": str(path),
                "error": f"file exceeds {self.max_file_size} bytes and was not scanned",
            })
            return []
        try:
            text = path.read_text(encoding="utf-8-sig", errors="strict")
        except OSError as exc:
            self.errors.append({"path": str(path), "error": str(exc)})
            return []
        except UnicodeDecodeError as exc:
            self.errors.append({
                "path": str(path),
                "error": f"file is not valid UTF-8: {exc}",
            })
            return []
        return self._scan_content(text, path)

    def scan_dir(self, path):
        findings = []
        if _is_link_like(path):
            self.errors.append({"path": str(path), "error": "symlink or junction skipped"})
            return findings
        files = []
        truncated_at = None
        for current, dirs, names in os.walk(path, followlinks=False):
            current_path = Path(current)
            traversable_dirs = []
            for name in sorted(dirs):
                if name in SKIP_DIRS:
                    continue
                candidate_dir = current_path / name
                if _is_link_like(candidate_dir):
                    self.errors.append({
                        "path": str(candidate_dir),
                        "error": "symlink or junction directory skipped",
                    })
                    continue
                traversable_dirs.append(name)
            dirs[:] = traversable_dirs
            for name in sorted(names):
                candidate = current_path / name
                if _is_link_like(candidate):
                    self.errors.append({
                        "path": str(candidate),
                        "error": "symlink directory entry skipped",
                    })
                    continue
                if not candidate.is_file():
                    continue
                if candidate.suffix.lower() not in SCAN_EXTS:
                    continue
                if len(files) >= self.max_files:
                    truncated_at = candidate
                    break
                files.append(candidate)
            if truncated_at is not None:
                break
        if truncated_at is not None:
            self.errors.append({
                "path": str(path),
                "error": (
                    f"file limit {self.max_files} reached before scanning "
                    f"{truncated_at}"
                ),
            })
        for f in files:
            findings.extend(self.scan_file(f))
        return findings

    def scan(self, path):
        p = Path(path)
        if p.is_file():
            return self.scan_file(p)
        if p.is_dir():
            return self.scan_dir(p)
        raise FileNotFoundError(path)
