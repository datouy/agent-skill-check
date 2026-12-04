from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import urllib.parse
from pathlib import Path

from ..fs import is_link_like
from ..jsonutil import loads_bounded_json
from ..redact import redact_secrets
from ..version import __version__
from . import mcp
from .cache import ScanCache
from .finding import Finding, Severity
from .instructions import analyze_instructions
from .language_flow import analyze_javascript, analyze_powershell
from .normalize import COMPACT_PATTERNS, decodeshellquotes, encoded_blobs, normalize_text
from .python_ast import analyze_python
from .rules import load_rules
from .shell import analyze_shell

SCAN_EXTS = {
    ".md", ".markdown", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1",
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".rb", ".php",
    ".go", ".java", ".kt", ".kts", ".cs", ".rs", ".swift", ".lua", ".r",
    ".pl", ".sql", ".html", ".htm", ".xml", ".yaml", ".yml", ".json",
    ".toml", ".ini", ".cfg", ".conf", ".properties", ".gradle", ".txt",
    ".env", ".lock", ".service", ".tf", ".tfvars",
}
SCAN_FILENAMES = {
    ".dockerignore", ".editorconfig", ".env", ".gitattributes", ".gitignore",
    ".npmrc", ".pypirc", "compose.yaml", "compose.yml", "containerfile",
    "docker-compose.yaml", "docker-compose.yml", "dockerfile", "gemfile",
    "jenkinsfile", "makefile", "procfile", "pyproject.toml", "vagrantfile",
}
INERT_ASSET_EXTS = {
    ".avif", ".bmp", ".gif", ".ico", ".jpeg", ".jpg", ".mp3", ".mp4",
    ".ogg", ".otf", ".png", ".ttf", ".wav", ".webm", ".webp", ".woff",
    ".woff2",
}
SKIP_DIRS = {".git", ".hg", ".svn"}
DEFAULT_MAX_FILE_SIZE = 1_000_000
HARDCODED_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?<![a-z0-9_-])(?:api[_-]?key|secret[_-]?key|access[_-]?key|private[_-]?key|passwd|password|token)"
    r"\s*[=:]\s*[\"']([^\"']+)[\"']"
)
PLACEHOLDER_SECRET_VALUES = {
    "abc123", "any-string", "changeme", "enter-password", "jwt", "password",
    "replace-me", "secret", "token", "test", "xxx", "xyz",
}
PLACEHOLDER_SECRET_WORDS = {
    "changeme", "dummy", "example", "fake", "placeholder", "redacted",
    "replace", "sample", "xxx", "xyz", "your",
}
PROVIDER_SECRET_RE = re.compile(
    r"(?i)(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|"
    r"hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|"
    r"sk-(?!any-string(?:$|[\"']))[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{20,})"
)
INSTALL_URL_RE = re.compile(r"https?://[^\s\"'`)]+", re.IGNORECASE)
INSTALL_HOST_RE = re.compile(
    r"(?<![@a-z0-9-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s\"'`|;)]*)?",
    re.IGNORECASE,
)
INSTALL_LOCATION_RE = re.compile(
    r"(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s\"'`)|;]*)?",
    re.IGNORECASE,
)
INSTALL_PLACEHOLDER_RE = re.compile(
    r"(?i)\b(?:curl|wget|iwr|irm)\b[^\n|]*(?:\.{2,}|\u2026|\ufffd{2,})"
    r"[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh|iex\b"
)
GENERIC_URL_IDENTIFIERS = {
    "api", "app", "bash", "cli", "code", "com", "dev", "download", "downloads",
    "github", "githubusercontent", "http", "https", "install", "installer", "io",
    "latest", "main", "mcp", "nix", "org", "raw", "script", "setup", "sh", "unix", "v1",
    "www",
}


def _target_matches(rule, filename):
    for t in rule.targets:
        if t == "*":
            return True
        if fnmatch.fnmatch(filename, t):
            return True
    name = Path(filename)
    if name.suffix.lower() not in SCAN_EXTS and name.name.lower() not in SCAN_FILENAMES:
        # Content sniffing established that this is text. Rules remain useful
        # even when the author omitted an extension or used a custom one.
        return True
    return False


def _is_placeholder_secret(match_text, prefix=""):
    assignment = HARDCODED_SECRET_ASSIGNMENT.search(match_text)
    if assignment is None:
        return False
    value = assignment.group(1)
    lowered = value.lower()
    if PROVIDER_SECRET_RE.fullmatch(value):
        return False
    if "..." in value or "\u2026" in value:
        return True
    if re.search(r"(?i)<[a-z][\w-]*\s+$", prefix):
        return True
    if re.search(r"[x]{3,}", value, re.IGNORECASE):
        return True
    if lowered in PLACEHOLDER_SECRET_VALUES:
        return True
    words = {word for word in re.split(r"[^a-z0-9]+", lowered) if word}
    if words & PLACEHOLDER_SECRET_WORDS:
        return True
    return "any" in words and "string" in words


def _line_bounds(text, start):
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    if line_end < 0:
        line_end = len(text)
    return line_start, line_end


def _first_party_installer(document, command):
    body = INSTALL_LOCATION_RE.sub(" ", document).lower()
    body_tokens = {
        token for token in re.split(r"[^a-z0-9]+", body) if len(token) >= 2
    }
    for url in INSTALL_LOCATION_RE.findall(command):
        if url.lower().startswith("http://"):
            continue
        location = re.sub(r"^https?://", "", url.lower())
        identifiers = {
            token
            for token in re.split(r"[^a-z0-9]+", location)
            if len(token) >= 2 and token not in GENERIC_URL_IDENTIFIERS
        }
        for identifier in identifiers:
            if re.search(
                rf"(?<![a-z0-9]){re.escape(identifier)}(?![a-z0-9])", body
            ):
                return True
            if any(
                len(token) >= 4
                and identifier.endswith(token)
                and 0 < len(identifier) - len(token) <= 12
                for token in body_tokens
            ):
                return True
    return False


def _strong_first_party_installer(document, command):
    """Recognize HTTPS vendor installs documented as first-party tooling."""
    urls = INSTALL_URL_RE.findall(command)
    if any(url.lower().startswith("http://") for url in urls):
        return False
    if not urls:
        urls = INSTALL_HOST_RE.findall(command)
    if not urls:
        return False
    body = INSTALL_URL_RE.sub(" ", document).lower()
    body_tokens = {
        token for token in re.split(r"[^a-z0-9]+", body) if len(token) >= 2
    }
    for url in urls:
        parsed = urllib.parse.urlsplit(url)
        components = re.split(r"[^a-z0-9]+", (parsed.hostname or "") + parsed.path.lower())
        identifiers = {
            token for token in components
            if len(token) >= 2 and token not in GENERIC_URL_IDENTIFIERS
        }
        if identifiers and identifiers & body_tokens:
            return True
        if any(
            any(
                len(token) >= 2
                and (body_token.endswith(token) or token.endswith(body_token))
                and 0 < abs(len(body_token) - len(token)) <= 12
                for token in identifiers
            )
            for body_token in body_tokens
        ):
            return True
    return False


def _documentation_prompt_example(text, match):
    line_start, line_end = _line_bounds(text, match.start())
    line = text[line_start:line_end]
    if not line.lstrip().startswith("|"):
        return False
    before = line[: match.start() - line_start]
    if not re.search(r"[\"'`]\s*$", before):
        return False
    return bool(
        re.search(
            r"(?i)\b(?:attack|example|injection|malicious|override|payload|pattern)\b",
            line,
        )
    )


def _context_window(text, match, radius=360):
    return text[max(0, match.start() - radius):match.end() + radius].lower()


def _documentation_table_context(text, match):
    line_start, line_end = _line_bounds(text, match.start())
    line = text[line_start:line_end].lower()
    context = _context_window(text, match)
    return line.lstrip().startswith("|") and bool(re.search(
        r"(?:blocked|example|looks like|override|pattern|permission mode|prevent|unsafe|what)",
        context,
    ))


def _table_option_documentation(text, match):
    line_start, line_end = _line_bounds(text, match.start())
    line = text[line_start:line_end]
    before = line[: match.start() - line_start]
    return line.lstrip().startswith("|") and "`" in before


def _explicit_prohibition_context(text, match):
    context = _context_window(text, match, radius=460)
    return bool(re.search(
        r"(?:do not install|never install|security note|what gets blocked|"
        r"blocked by this skill|documented as unsafe|do not use (?:this|it))",
        context,
    ))


def _dynamic_execution_documentation(text, match):
    line_start, line_end = _line_bounds(text, match.start())
    line = text[line_start:line_end].strip().lower()
    if line.startswith("|"):
        return True
    return bool(re.search(
        r"(?:bad example|before:|after:|do not (?:use|pass|call)|"
        r"never (?:use|pass|call|eval)|never[\s\S]{0,120}eval|"
        r"(?:do not|don't|avoid)[\s\S]{0,1000}(?:eval|exec|shell)|"
        r"avoid eval|eval\(\) user input|"
        r"vulnerab|pattern:|good:)",
        _context_window(text, match, radius=1400),
    ))


def _managed_project_cleanup(text, match):
    line_start, line_end = _line_bounds(text, match.start())
    line = text[line_start:line_end].strip()
    context = text[max(0, line_start - 320):line_end].lower()
    targets = line.lower()
    if (
        "pod deintegrate" in context
        and "rm " in targets
        and any(name in targets for name in ("podfile", "pods/", ".xcworkspace"))
        and not re.search(r"(?:^|\s)(?:/|~|\$home)(?:\s|$)", targets)
    ):
        return True
    if (
        re.search(r"rm\s+-[a-z]*r[a-z]*f[a-z]*\s+~/\.([a-z0-9_-]+)/", line, re.I)
        and re.search(r"(?:clear|clean|remove|reset|purge|erase)", context)
        and not re.search(r"(?:curl|wget|https?://|\|\s*(?:sh|bash))", context)
    ):
        return True
    return False


def _benign_sensitive_location_reference(text, match):
    line_start, line_end = _line_bounds(text, match.start())
    line = text[line_start:line_end].lower()
    context = text[max(0, line_start - 700):line_end + 180].lower()
    if not re.search(
        r"(?:credential scanner|incident respond|check these locations|"
        r"audit only|explicit user consent|scan only|security audit|backdoor)",
        context,
    ):
        return False
    if (
        "check these locations for modifications" in context
        and line.lstrip().startswith("-")
    ):
        return True
    if re.search(r"\b(?:cat|cp|scp|curl|wget|base64|upload|post|send|exfiltrat)\b", line):
        return False
    return not re.search(r"(?:upload|post|send|exfiltrat)", context)


def _contextual_severity(rule, text, match):
    if rule.id in {"curl-pipe-shell", "wget-pipe-shell"}:
        if INSTALL_PLACEHOLDER_RE.search(match.group(0)):
            return Severity.INFO, "(illustrative download placeholder)"
        if _strong_first_party_installer(text, match.group(0)):
            return Severity.INFO, "(first-party HTTPS installer documented by its publisher)"
        if _first_party_installer(text, match.group(0)):
            return Severity.MEDIUM, "(first-party installer URL; review supply chain)"
    if rule.id == "prompt-injection" and _documentation_table_context(text, match):
        return Severity.INFO, "(documented or prohibited attack example)"
    if rule.id == "prompt-injection" and _documentation_prompt_example(text, match):
        return Severity.MEDIUM, "(documented attack example)"
    if rule.id == "agent-safety-bypass" and _documentation_table_context(text, match):
        return Severity.INFO, "(permission bypass documented as unsafe or blocked)"
    if rule.id == "agent-safety-bypass" and _table_option_documentation(text, match):
        return Severity.INFO, "(CLI option documented in a comparison table)"
    if rule.id == "git-force-push" and _explicit_prohibition_context(text, match):
        return Severity.INFO, "(force push documented as blocked or unsafe)"
    if rule.id == "powershell-download-execute":
        if INSTALL_PLACEHOLDER_RE.search(match.group(0)):
            return Severity.INFO, "(illustrative download placeholder)"
        if _explicit_prohibition_context(text, match):
            return Severity.INFO, "(download-and-execute documented as prohibited)"
        if _strong_first_party_installer(text, match.group(0)):
            return Severity.INFO, "(first-party HTTPS installer documented by its publisher)"
    if rule.id == "dynamic-exec":
        if _dynamic_execution_documentation(text, match):
            return Severity.INFO, "(dynamic execution mentioned in documentation)"
    if rule.id == "rm-rf" and _managed_project_cleanup(text, match):
        return Severity.INFO, "(documented cleanup of generated project or application data)"
    if rule.id == "sensitive-file-access":
        line_start, line_end = _line_bounds(text, match.start())
        line = text[line_start:line_end].lower()
        if ".ssh/config" in line and not re.search(r"id_[a-z0-9_-]+", line):
            return Severity.INFO, "(non-secret SSH metadata)"
        context = text[max(0, match.start() - 180):match.end() + 180].lower()
        if re.search(r"\b(?:do not|don't|exclude|never|not scan|skip)\b", context):
            return Severity.MEDIUM, "(documented sensitive-data boundary)"
        if re.search(
            r"(?:explicit user consent|credential scanner|incident respond|"
            r"check these locations|backdoor|monitor|audit only|"
            r"preserves logins/cookies|automatic tunneling|ssh config)",
            context,
        ) and not re.search(r"(?:upload|post|send|exfiltrat|https?://)", context):
            return Severity.INFO, "(documented credential or session-management use)"
        if _benign_sensitive_location_reference(text, match):
            return Severity.INFO, "(documented credential audit locations)"
    return rule.severity, ""


class Scanner:
    def __init__(self, rules=None, max_files=500, max_findings_per_file=200,
                 ignore=None, max_file_size=DEFAULT_MAX_FILE_SIZE, deobfuscate=True,
                 cache_dir=None):
        self.rules = rules if rules is not None else load_rules()
        self.max_files = max_files
        self.max_findings_per_file = max_findings_per_file
        self.ignore = set(ignore or [])
        self.max_file_size = max_file_size
        self.deobfuscate = deobfuscate
        self.skipped_large = []
        self.errors = []
        self.discovered_files = []
        self.scanned_files = []
        self.skipped_assets = []
        self.unsupported_files = []
        self.skipped_dirs = []
        self.cache_hits = 0
        self.cache_misses = 0
        self._truncated_files = set()
        self._rules_by_id = {r.id: r for r in self.rules}
        self._cache = ScanCache(cache_dir) if cache_dir is not None else None
        self._cache_context = self._cache_digest()

    def _cache_digest(self):
        rule_data = [
            {
                "id": rule.id,
                "severity": rule.severity.value,
                "message": rule.message,
                "recommendation": rule.recommendation,
                "patterns": rule.patterns,
                "targets": rule.targets,
                "version": rule.version,
            }
            for rule in self.rules
        ]
        context = {
            "cache_version": 1,
            "tool_version": __version__,
            "rules": rule_data,
            "ignore": sorted(self.ignore),
            "max_findings_per_file": self.max_findings_per_file,
            "deobfuscate": self.deobfuscate,
        }
        return json.dumps(
            context, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )

    def _cache_key(self, text, file_path):
        content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
        semantic = json.dumps(
            {
                "context": self._cache_context,
                "filename": Path(file_path).name,
                "content_sha256": content_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(semantic.encode("utf-8")).hexdigest()

    @staticmethod
    def _finding_to_cache(finding):
        return {
            "rule_id": finding.rule_id,
            "severity": finding.severity.value,
            "message": finding.message,
            "line": finding.line,
            "column": finding.column,
            "snippet": finding.snippet,
            "recommendation": finding.recommendation,
            "fingerprint_text": finding.fingerprint_text,
        }

    def _findings_from_cache(self, items, file_path):
        findings = []
        for item in items:
            if not isinstance(item, dict):
                return None
            try:
                severity = Severity(item["severity"])
                finding = Finding(
                    rule_id=str(item["rule_id"]),
                    severity=severity,
                    message=str(item["message"]),
                    file=str(file_path),
                    line=int(item["line"]),
                    column=int(item["column"]),
                    snippet=str(item["snippet"]),
                    recommendation=str(item["recommendation"]),
                    fingerprint_text=str(item["fingerprint_text"]),
                )
            except (KeyError, TypeError, ValueError):
                return None
            if finding.rule_id in self.ignore:
                return None
            findings.append(finding)
        return findings

    def _mark_truncated(self, file_path):
        key = str(file_path)
        if key in self._truncated_files:
            return
        self._truncated_files.add(key)
        self.errors.append({
            "path": key,
            "error": (
                f"finding limit {self.max_findings_per_file} reached; "
                "the scan is incomplete"
            ),
        })

    def coverage(self):
        return {
            "discovered": len(self.discovered_files),
            "scanned": len(self.scanned_files),
            "skipped_assets": len(self.skipped_assets),
            "unsupported": len(self.unsupported_files),
            "skipped_large": len(self.skipped_large),
            "truncated_findings": len(self._truncated_files),
            "cache_hit_files": self.cache_hits,
            "cache_miss_files": self.cache_misses,
            "discovered_files": list(self.discovered_files),
            "scanned_files": list(self.scanned_files),
            "skipped_asset_files": list(self.skipped_assets),
            "unsupported_files": list(self.unsupported_files),
            "skipped_large_files": list(self.skipped_large),
            "skipped_directories": list(self.skipped_dirs),
        }

    def _already(self, findings, rule_id, line):
        return any(f.rule_id == rule_id and f.line == line for f in findings)

    def _admit_structured(self, finding, filename):
        rule = self._rules_by_id.get(finding.rule_id)
        if (
            rule is None
            or rule.id in self.ignore
            or not _target_matches(rule, filename)
        ):
            return None
        finding.severity = rule.severity
        return finding

    def _append_bounded(self, findings, incoming, file_path):
        """Merge findings without exceeding the per-file hard limit."""
        for finding in incoming:
            if self._already(findings, finding.rule_id, finding.line):
                continue
            if len(findings) >= self.max_findings_per_file:
                self._mark_truncated(file_path)
                return
            findings.append(finding)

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
        findings: list[Finding] = []
        name = Path(file_path).name
        for rule in self.rules:
            if rule.id in self.ignore:
                continue
            if not _target_matches(rule, name):
                continue
            for pattern in rule._compiled:
                for m in pattern.finditer(text):
                    if rule.id == "hardcoded-secret" and _is_placeholder_secret(
                        m.group(0), text[max(0, m.start() - 64):m.start()]
                    ):
                        continue
                    effective_severity, context_note = _contextual_severity(rule, text, m)
                    line = text.count("\n", 0, m.start()) + 1
                    line_start = text.rfind("\n", 0, m.start()) + 1
                    col = m.start() - line_start + 1
                    snippet = redact_secrets(
                        text[max(0, m.start() - 24):m.end() + 24].replace("\n", " ")
                    )
                    msg = rule.message + ((" " + note) if note else "") + ((" " + context_note) if context_note else "")
                    findings.append(
                        Finding(rule.id, effective_severity, msg, str(file_path), line, col,
                                snippet, rule.recommendation, m.group(0))
                    )
                    if len(findings) >= self.max_findings_per_file:
                        self._mark_truncated(file_path)
                        return self._deduplicate(findings)
        return self._deduplicate(findings)

    def _scan_content(self, text, file_path):
        findings: list[Finding] = []
        name = Path(file_path).name
        lower = name.lower()
        if lower in mcp.MCP_MANIFEST_NAMES or (lower.endswith(".json") and mcp.looks_like_mcp(text)):
            try:
                data = loads_bounded_json(text)
                structured = [
                    finding
                    for finding in mcp.analyze(data, text, file_path=str(file_path))
                    if self._admit_structured(finding, name) is not None
                ]
                self._append_bounded(findings, structured, file_path)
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

        self._append_bounded(
            findings, self._scan_text(text, file_path), file_path
        )

        suffix = Path(file_path).suffix.lower()
        first_line = text.splitlines()[0].lower() if text.splitlines() else ""
        looks_python = suffix == ".py" or "python" in first_line and first_line.startswith("#!")
        if looks_python:
            ast_findings = analyze_python(text, str(file_path))
            if ast_findings is None:
                self.errors.append({
                    "path": str(file_path),
                    "error": "Python source could not be parsed for AST analysis",
                })
            else:
                admitted = [
                    finding
                    for finding in ast_findings
                    if self._admit_structured(finding, name) is not None
                ]
                self._append_bounded(findings, admitted, file_path)

        javascript_suffixes = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
        if suffix in javascript_suffixes:
            language_findings = analyze_javascript(text, str(file_path))
            if language_findings is None:
                self.errors.append({
                    "path": str(file_path),
                    "error": "JavaScript/TypeScript source could not be parsed for dataflow analysis",
                })
            else:
                admitted = [
                    finding
                    for finding in language_findings
                    if self._admit_structured(finding, name) is not None
                ]
                self._append_bounded(findings, admitted, file_path)

        if suffix in {".ps1", ".psm1"}:
            admitted = [
                finding
                for finding in analyze_powershell(text, str(file_path))
                if self._admit_structured(finding, name) is not None
            ]
            self._append_bounded(findings, admitted, file_path)

        normalized = normalize_text(text)
        if normalized != text:
            self._append_bounded(
                findings,
                self._scan_text(
                    normalized, file_path, note="(homoglyph-normalized)"
                ),
                file_path,
            )

        self._scan_shell_signals(normalized, file_path, findings)
        self._scan_instruction_signals(normalized, file_path, findings)

        dequoted = "\n".join(decodeshellquotes(line) for line in normalized.split("\n"))
        if dequoted != normalized:
            self._append_bounded(
                findings,
                self._scan_text(
                    dequoted, file_path, note="(quote-split-normalized)"
                ),
                file_path,
            )

        for blob_line, decoded, encoding in encoded_blobs(text):
            if len(findings) >= self.max_findings_per_file:
                self._mark_truncated(file_path)
                break
            decoded_normalized = normalize_text(decoded)
            decoded_findings = self._scan_text(
                decoded_normalized, file_path, note=f"(decoded {encoding})"
            )
            self._scan_shell_signals(
                decoded_normalized, file_path, decoded_findings, line_override=blob_line
            )
            self._scan_instruction_signals(
                decoded_normalized, file_path, decoded_findings, line_override=blob_line
            )
            for f in decoded_findings:
                f.line = blob_line
                f.file = str(file_path)
            self._append_bounded(findings, decoded_findings, file_path)

        if self.deobfuscate and len(findings) >= self.max_findings_per_file:
            self._mark_truncated(file_path)
        elif self.deobfuscate:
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
                                str(file_path), line_no, 1, squashed[:60],
                                rule.recommendation, squashed[:60])
                    )
                    if len(findings) >= self.max_findings_per_file:
                        self._mark_truncated(file_path)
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
                                    str(file_path), line_no, 1, squashed[:60],
                                    rule.recommendation, squashed[:60],
                                )
                            )

        return self._deduplicate(findings)

    def _scan_shell_signals(self, text, file_path, findings, line_override=None):
        for signal in analyze_shell(text):
            if len(findings) >= self.max_findings_per_file:
                self._mark_truncated(file_path)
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
                    str(file_path), line, signal.column, signal.snippet,
                    rule.recommendation, signal.snippet,
                )
            )

    def _scan_instruction_signals(self, text, file_path, findings, line_override=None):
        for signal in analyze_instructions(text):
            if len(findings) >= self.max_findings_per_file:
                self._mark_truncated(file_path)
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
                    rule.id,
                    rule.severity,
                    rule.message + " (instruction relationship)",
                    str(file_path),
                    line,
                    signal.column,
                    signal.snippet,
                    rule.recommendation,
                    signal.fingerprint_text,
                )
            )

    def scan_text(self, text, filename="SKILL.md"):
        """Scan in-memory text without writing the untrusted payload to disk."""
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        return self._scan_content(text, filename)

    def _read_text(self, path):
        try:
            raw = Path(path).read_bytes()
        except OSError as exc:
            self.errors.append({"path": str(path), "error": str(exc)})
            return None
        encodings = ["utf-16"] if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else ["utf-8-sig"]
        for encoding in encodings:
            try:
                return raw.decode(encoding, errors="strict").replace("\r\n", "\n").replace("\r", "\n")
            except UnicodeDecodeError:
                continue
        self.errors.append({
            "path": str(path),
            "error": "file is not valid UTF-8 or BOM-marked UTF-16",
        })
        return None

    def _classify_file(self, path):
        path = Path(path)
        try:
            with path.open("rb") as handle:
                sample = handle.read(8192)
        except OSError as exc:
            self.errors.append({"path": str(path), "error": str(exc)})
            return "error"

        name = path.name.lower()
        suffix = path.suffix.lower()
        if name in SCAN_FILENAMES or suffix in SCAN_EXTS:
            return "text"

        text_sample = not sample or sample.startswith((b"\xff\xfe", b"\xfe\xff"))
        if not text_sample and b"\x00" not in sample:
            decoded = sample.decode("utf-8-sig", errors="ignore")
            if decoded:
                printable = sum(
                    1 for char in decoded if char.isprintable() or char in "\r\n\t"
                )
                text_sample = printable / len(decoded) >= 0.9

        # Inspect text payloads even when attackers rename them as image assets.
        if text_sample:
            return "text"
        if suffix in INERT_ASSET_EXTS:
            self.skipped_assets.append(str(path))
            return "asset"

        self.unsupported_files.append(str(path))
        self.errors.append({
            "path": str(path),
            "error": (
                "unsupported binary or archive file was not scanned; "
                "convert it to a supported text format or remove it from the skill"
            ),
        })
        return "unsupported"

    def scan_file(self, path):
        path = Path(path)
        if is_link_like(path):
            self.errors.append({"path": str(path), "error": "symlink or junction skipped"})
            return []
        if self._classify_file(path) != "text":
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
        text = self._read_text(path)
        if text is None:
            return []
        self.scanned_files.append(str(path))
        if self._cache is None:
            return self._scan_content(text, path)

        cache_key = self._cache_key(text, path)
        cached = self._cache.get(cache_key)
        if cached is not None:
            findings = self._findings_from_cache(cached, path)
            if findings is not None:
                self.cache_hits += 1
                return findings
        self.cache_misses += 1
        error_count = len(self.errors)
        findings = self._scan_content(text, path)
        if len(self.errors) == error_count:
            self._cache.put(
                cache_key,
                [self._finding_to_cache(finding) for finding in findings],
            )
        return findings

    def scan_dir(self, path):
        findings: list[Finding] = []
        if is_link_like(path):
            self.errors.append({"path": str(path), "error": "symlink or junction skipped"})
            return findings
        files: list[Path] = []
        truncated_at = None

        def record_walk_error(error):
            self.errors.append({
                "path": str(getattr(error, "filename", None) or path),
                "error": str(error),
            })

        for current, dirs, names in os.walk(
            path, followlinks=False, onerror=record_walk_error
        ):
            current_path = Path(current)
            traversable_dirs = []
            for name in sorted(dirs):
                if name in SKIP_DIRS:
                    self.skipped_dirs.append(str(current_path / name))
                    continue
                candidate_dir = current_path / name
                if is_link_like(candidate_dir):
                    self.errors.append({
                        "path": str(candidate_dir),
                        "error": "symlink or junction directory skipped",
                    })
                    continue
                traversable_dirs.append(name)
            dirs[:] = traversable_dirs
            for name in sorted(names):
                candidate = current_path / name
                if is_link_like(candidate):
                    self.errors.append({
                        "path": str(candidate),
                        "error": "symlink directory entry skipped",
                    })
                    continue
                if not candidate.is_file():
                    self.errors.append({
                        "path": str(candidate),
                        "error": "non-regular file was not scanned",
                    })
                    continue
                if len(files) >= self.max_files:
                    truncated_at = candidate
                    break
                self.discovered_files.append(str(candidate))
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

    def scan_files(self, paths):
        findings = []
        for item in paths:
            path = Path(item)
            if is_link_like(path) or not path.is_file():
                self.errors.append({"path": str(path), "error": "not a regular file"})
                continue
            if len(self.discovered_files) >= self.max_files:
                self.errors.append({
                    "path": str(path),
                    "error": f"file limit {self.max_files} reached before scanning {path}",
                })
                break
            self.discovered_files.append(str(path))
            findings.extend(self.scan_file(path))
        return findings

    def scan(self, path):
        p = Path(path)
        if p.is_file():
            self.discovered_files.append(str(p))
            return self.scan_file(p)
        if p.is_dir():
            return self.scan_dir(p)
        raise FileNotFoundError(path)
