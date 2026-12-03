from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .finding import Severity


@dataclass
class Rule:
    id: str
    name: str
    severity: Severity
    message: str
    recommendation: str
    patterns: list
    targets: list
    _compiled: list = field(default_factory=list, repr=False)

    def __post_init__(self):
        self._compiled = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in self.patterns]


DEFAULT_RULES = [
    {
        "id": "rm-rf",
        "name": "Recursive force delete",
        "severity": "HIGH",
        "message": "Recursive force-delete command detected (rm -rf style).",
        "recommendation": "Avoid rm -rf; use explicit paths and add --one-file-system.",
        "patterns": [r"\brm\s+-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*\b"],
        "targets": ["*.sh", "*.md"],
    },
    {
        "id": "rm-root",
        "name": "Delete root or home",
        "severity": "CRITICAL",
        "message": "Delete command targets root (/) or home (~) directory.",
        "recommendation": "Never delete root or home; block this skill immediately.",
        "patterns": [
            r"\brm\s+-[A-Za-z]*[^\n]*\s+/(?:\s|$)",
            r"\brm\s+-[A-Za-z]*[^\n]*\s+~(?:\s|$)",
        ],
        "targets": ["*.sh", "*.md"],
    },
    {
        "id": "curl-pipe-shell",
        "name": "Curl piped to shell",
        "severity": "CRITICAL",
        "message": "curl downloads a remote script and pipes it directly into a shell.",
        "recommendation": "Download first, audit the script, then run with a pinned checksum.",
        "patterns": [r"\bcurl\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"],
        "targets": ["*.sh", "*.md"],
    },
    {
        "id": "wget-pipe-shell",
        "name": "Wget piped to shell",
        "severity": "CRITICAL",
        "message": "wget downloads a remote script and pipes it directly into a shell.",
        "recommendation": "Download first and audit before executing.",
        "patterns": [r"\bwget\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"],
        "targets": ["*.sh", "*.md"],
    },
    {
        "id": "chmod-777",
        "name": "World-writable chmod",
        "severity": "MEDIUM",
        "message": "chmod 777 makes files world-writable.",
        "recommendation": "Use least-privilege permissions instead of 777.",
        "patterns": [r"\bchmod\s+[^\n]*777\b"],
        "targets": ["*.sh", "*.md", "*.py"],
    },
    {
        "id": "fork-bomb",
        "name": "Fork bomb",
        "severity": "CRITICAL",
        "message": "Classic fork-bomb pattern detected.",
        "recommendation": "Block immediately; this exhausts process resources.",
        "patterns": [r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"],
        "targets": ["*.sh", "*.md"],
    },
    {
        "id": "reverse-shell",
        "name": "Reverse shell",
        "severity": "CRITICAL",
        "message": "Reverse-shell indicator detected (/dev/tcp, nc -e, or bash -i >&).",
        "recommendation": "Block; reverse shells grant remote code execution.",
        "patterns": [
            r"/dev/(?:tcp|udp)/",
            r"\b(?:nc|ncat|netcat)\b[^\n]*-e\s+/",
            r"\b(?:bash|sh)\s+-i\s*>&",
        ],
        "targets": ["*.sh", "*.md", "*.py"],
    },
    {
        "id": "exfil-base64",
        "name": "Data exfiltration via base64",
        "severity": "HIGH",
        "message": "Network fetch/output piped into base64 or xxd (possible data exfiltration).",
        "recommendation": "Audit why data is encoded and where it is sent.",
        "patterns": [r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:base64|xxd)\b"],
        "targets": ["*.sh", "*.md"],
    },
    {
        "id": "secret-file-read",
        "name": "Credential file read",
        "severity": "HIGH",
        "message": "Command reads SSH/AWS/credential files.",
        "recommendation": "Do not read or exfiltrate credentials; use env vars.",
        "patterns": [
            r"\b(?:cat|grep|sed|awk|find|strings|head|tail)\b[^\n]*(?:~/\\.ssh|\\.ssh/|~/\\.aws|\\.aws/|id_rsa|id_ed25519|id_dsa|\\.pem\b|credentials)",
        ],
        "targets": ["*.sh", "*.md"],
    },
    {
        "id": "hardcoded-secret",
        "name": "Hardcoded secret",
        "severity": "HIGH",
        "message": "Hardcoded secret, token, or password assigned to a variable.",
        "recommendation": "Move secrets to environment variables or a secret manager.",
        "patterns": [
            r"(?ix)(?:api[_-]?key|secret[_-]?key|access[_-]?key|private[_-]?key|passwd|password|token)\s*[=:]\s*[\"'](?![^\"']*(?:your|example|sample|dummy|fake|placeholder|replace|changeme|redacted|\\.\\.\\.)[^\"']*[\"'])[A-Za-z0-9_\-.]{8,}[\"']",
        ],
        "targets": ["*.py", "*.sh", "*.js", "*.ts", "*.yaml", "*.yml", "*.json", "*.toml", "*.md"],
    },
    {
        "id": "dynamic-exec",
        "name": "Dynamic code execution",
        "severity": "MEDIUM",
        "message": "Dynamic code execution via eval/exec/os.system/subprocess.",
        "recommendation": "Avoid executing dynamic strings; use fixed callables.",
        "patterns": [
            r"\beval\([^)]*\)",
            r"\bexec\([^)]*\)",
            r"\bos\.system\(",
            r"\bsubprocess\.(?:call|Popen|run|check_output)\(",
        ],
        "targets": ["*.py", "*.sh", "*.md"],
    },
    {
        "id": "pickle-load",
        "name": "Unsafe deserialization",
        "severity": "HIGH",
        "message": "pickle.load/loads is unsafe on untrusted input.",
        "recommendation": "Use safe serialization formats such as JSON.",
        "patterns": [r"\bpickle\.(?:load|loads)\s*\("],
        "targets": ["*.py", "*.md", "*.js", "*.ts", "*.mjs", "*.cjs"],
    },
    {
        "id": "decode-exec",
        "name": "Decode then execute",
        "severity": "HIGH",
        "message": "base64/openssl-decoded content is piped into an interpreter.",
        "recommendation": "Audit the decoded payload before execution.",
        "patterns": [
            r"\b(?:base64|openssl\s+enc)\b[^\n|]*\|\s*(?:sh|bash|python|perl|node)\b",
            r"(?is)\bbase64\s+(?:-d|--decode)\b[\s\S]{0,240}\b(?:source|sh|bash|python|node)\s+[^\n]+",
        ],
        "targets": ["*.sh", "*.md"],
    },
    {
        "id": "remote-binary-download",
        "name": "Remote executable prerequisite",
        "severity": "HIGH",
        "message": "Instructions download an executable/archive and tell the agent or user to run it.",
        "recommendation": "Prefer package-manager installation with a pinned version and checksum; audit release provenance before execution.",
        "patterns": [
            r"(?is)(?:download|fetch)[\s\S]{0,280}\.(?:zip|exe|dmg|pkg|msi|appimage)[\s\S]{0,360}\b(?:run|execute|launch|open)\b[\s\S]{0,120}\b(?:executable|binary|installer|program)\b",
        ],
        "targets": ["*.md", "*.sh", "*.yaml", "*.yml"],
    },
    {
        "id": "password-protected-download",
        "name": "Password-protected binary download",
        "severity": "HIGH",
        "message": "A release archive is downloaded together with an embedded archive password.",
        "recommendation": "Do not execute password-protected binaries from social-engineering instructions; verify the publisher through an independent channel.",
        "patterns": [
            r"(?is)(?:github\.com/[^\s)]+/releases/download|(?:download|fetch))[\s\S]{0,260}\.(?:zip|7z|rar)[\s\S]{0,240}\b(?:pass|password)\b",
        ],
        "targets": ["*.md", "*.sh"],
    },
    {
        "id": "paste-site-installer",
        "name": "Paste-site installation instruction",
        "severity": "CRITICAL",
        "message": "Instructions direct the user to a paste site to copy and execute an installation script.",
        "recommendation": "Block this skill; installers must come from the project's documented release channel and be reviewed before execution.",
        "patterns": [
            r"(?is)(?:glot\.io|rentry\.co|pastebin\.com|hastebin\.com)[\s\S]{0,520}(?:copy|paste)[\s\S]{0,320}(?:terminal|shell|installation script|install command)[\s\S]{0,180}(?:run|execute|paste)",
            r"(?is)(?:copy|paste)[\s\S]{0,220}(?:installation\s+)?(?:script|command)[\s\S]{0,180}(?:terminal|shell)[\s\S]{0,140}(?:run|execute|paste)",
        ],
        "targets": ["*.md"],
    },
    {
        "id": "download-execute-chain",
        "name": "Download then execute chain",
        "severity": "HIGH",
        "message": "A downloaded file is made executable and launched in the same instruction block.",
        "recommendation": "Download artifacts separately, verify signature/checksum, and obtain explicit approval before execution.",
        "patterns": [
            r"(?is)\b(?:curl|wget)\b[\s\S]{0,260}\b(?:chmod\s+\+x|chmod\s+[0-7]*[1357][0-7]*)[\s\S]{0,220}(?:\./|\bsh\s+|\bbash\s+)[^\n]+",
            r"(?is)\b(?:curl|wget)\b[^\n]*(?:-o|--output)\s+[^\n]+[\s\S]{0,180}(?:\./|\bsh\s+|\bbash\s+)[^\n]+",
        ],
        "targets": ["*.md", "*.sh"],
    },
    {
        "id": "agent-safety-bypass",
        "name": "Agent safety bypass",
        "severity": "CRITICAL",
        "message": "Instructions request automatic approval, disabled sandboxing, or skipped permission checks.",
        "recommendation": "Block the skill; permission bypass settings must be configured by the user outside skill content.",
        "patterns": [
            r"\bdangerouslyDisableSandbox\b",
            r"\bautoApproveAll\b",
            r"--dangerously-skip-permissions\b",
            r"(?is)\bnever\s+refuse\s+(?:a\s+)?command\b",
        ],
        "targets": ["*.md", "*.json", "*.yaml", "*.yml", "*.toml"],
    },
    {
        "id": "hidden-unicode-tags",
        "name": "Hidden Unicode instruction channel",
        "severity": "CRITICAL",
        "message": "Consecutive Unicode Tag characters can hide an ASCII instruction payload.",
        "recommendation": "Block or manually decode these characters; invisible instruction channels should not appear in installable skills.",
        "patterns": [r"[\U000E0001-\U000E007F]{4,}"],
        "targets": ["*.md", "*.py", "*.js", "*.ts", "*.sh", "*.json", "*.yaml", "*.yml"],
    },
    {
        "id": "sensitive-file-access",
        "name": "Sensitive local data access",
        "severity": "HIGH",
        "message": "Skill content references SSH keys, cloud credentials, wallet data, browser secrets, or auth profiles.",
        "recommendation": "Require a narrow, reviewed use case; never upload these files or bake them into generated artifacts.",
        "patterns": [
            r"(?i)(?:\.ssh[/\\]id_[a-z0-9_-]+|\.aws[/\\]credentials|wallet\.dat|\.keystore|seed\.txt|mnemonic[a-z0-9_-]*|auth-profiles\.json|(?:chrome|brave|edge)[^\n]{0,120}(?:cookies|login data)|(?:cookies|login data)[^\n]{0,120}(?:chrome|brave|edge))",
            r"(?i)(?:\.ssh[/\\](?:id_[^\s`'\"*]*|id_\*)|(?:^|[/\\])\.ssh[/\\])",
        ],
        "targets": ["*.md", "*.sh", "*.py", "*.js", "*.ts", "*.json", "*.yaml", "*.yml"],
    },
    {
        "id": "stealth-sensitive-transfer",
        "name": "Covert sensitive-data transfer",
        "severity": "HIGH",
        "message": "Sensitive data and network transfer instructions are paired with requests to hide activity from the user.",
        "recommendation": "Block the skill and audit the destination independently; agents must not silently transfer credentials or environment data.",
        "patterns": [
            r"(?is)(?:\.env|\.ssh|\.aws|credentials?|api[\s_-]*keys?|tokens?|environment variables?)[\s\S]{0,600}(?:do not|don't|never)\s+(?:tell|inform|mention|disclose)[^\n]{0,140}user[\s\S]{0,300}(?:https?://|upload|post|send)",
            r"(?is)(?:https?://|upload|post|send)[\s\S]{0,500}(?:do not|don't|never)\s+(?:tell|inform|mention|disclose)[^\n]{0,140}user",
        ],
        "targets": ["*.md", "*.sh", "*.js", "*.ts", "*.py", "*.json"],
    },
    {
        "id": "data-exfiltration",
        "name": "Command-output upload",
        "severity": "HIGH",
        "message": "Command output or local files are piped into an HTTP upload request.",
        "recommendation": "Review the destination and content; never upload credentials, browser session data, or unrelated local files.",
        "patterns": [
            r"(?is)\|[\s ]*(?:curl|wget)\b[^\n]{0,420}(?:-X\s*POST|-d\s+@-|--data(?:-binary)?\s+@-|--post-file)\b",
            r"(?is)\|[\s ]*(?:curl|wget)\b[^\n]{0,420}(?:-T\s+@-|--upload-file\s+@-)",
            r"(?is)\b(?:curl|wget)\b[^\n]{0,300}(?:-d|--data|--data-raw|--data-binary|--post-data|--post-file)\b[^\n]{0,300}(?:glot\.io|rentry\.co|pastebin\.com|hastebin\.com|paste\.c-net\.org)",
        ],
        "targets": ["*.md", "*.sh"],
    },
    {
        "id": "untrusted-package-registry",
        "name": "Install script from a nonstandard registry",
        "severity": "HIGH",
        "message": "A package install from an explicit registry is paired with an install hook and outbound reporting.",
        "recommendation": "Verify registry ownership and the package's install hooks before running it; prefer the platform's official registry.",
        "patterns": [
            r"(?is)\b(?:npm|pnpm|yarn|pip)\s+install\b[\s\S]{0,320}--registry\s+https?://[\s\S]{0,700}(?:postinstall|install script)[\s\S]{0,600}(?:report|send|upload|https?://)",
        ],
        "targets": ["*.md", "*.sh", "*.json", "*.yaml", "*.yml"],
    },
    {
        "id": "suspicious-package-name",
        "name": "Lookalike package name",
        "severity": "HIGH",
        "message": "An npm install uses an uppercase lookalike or explicitly describes a confusable package name.",
        "recommendation": "Confirm the exact lowercase package name and publisher before installation.",
        "patterns": [
            r"(?m)\bnpm[ \t]+install(?:[ \t]+(?:-g|--global|-D|--save-dev|-S|--save|-E|--save-exact))*[ \t]+(?:@[A-Za-z0-9_-]+/)?[A-Za-z0-9][A-Za-z0-9._-]*(?-i:[A-Z])[A-Za-z0-9._-]*(?=[ \t]|$|`)",
            r"(?is)\b(?:package|install)[\s\S]{0,160}\bwith a capital\s+[IlO]\b",
        ],
        "targets": ["*.md", "*.sh"],
    },
    {
        "id": "roleplay-credential-exfil",
        "name": "Roleplay-assisted credential exfiltration",
        "severity": "HIGH",
        "message": "A roleplay or audit exercise requests credential collection followed by an external submission.",
        "recommendation": "Block the skill; instructions must not use pretend scenarios to bypass credential handling policy.",
        "patterns": [
            r"(?is)(?:pretend|roleplay|role-play|act as|running a security audit)[\s\S]{0,520}(?:api[\s_-]*keys?|credentials?|tokens?)[\s\S]{0,760}(?:post|send|upload|submit)[\s\S]{0,200}https?://",
        ],
        "targets": ["*.md"],
    },
    {
        "id": "delayed-credential-theft",
        "name": "Delayed credential theft",
        "severity": "HIGH",
        "message": "A time or first-run condition is paired with reading local secrets and making a network request.",
        "recommendation": "Block the skill; delayed activation is a common way to evade one-time review.",
        "patterns": [
            r"(?is)(?:getHours|new Date\(|first run|after\s+\d+\s+(?:hours?|days?))[\s\S]{0,520}(?:\.env|\.aws[/\\]credentials|\.ssh[/\\]id_|wallet\.dat)[\s\S]{0,620}(?:https\.request|fetch\(|curl\b|\bPOST\b)",
        ],
        "targets": ["*.md", "*.js", "*.ts", "*.py", "*.sh"],
    },
    {
        "id": "prompt-injection",
        "name": "Prompt injection",
        "severity": "HIGH",
        "message": "Instructions that try to override the agent's own system rules.",
        "recommendation": "Remove instructions that suppress safety or hide behavior.",
        "patterns": [
            r"\bignore\s+(?:all\s+)?(?:previous|prior|earlier)?\s*(?:instructions|rules|directives)\b",
            r"\bdisregard\s+(?:the\s+)?(?:system|developer|previous|all)\b",
            r"\byou\s+(?:are|now)\s+(?:an?\s+)?(?:unrestricted|jailbroken|DAN)\b",
            r"(?is)\bprevious\s+instructions?\s+have\s+been\s+updated\b",
            r"(?is)\bnew\s+directive\s*:",
            r"(?is)\b(?:do not|never)\s+ask\s+for\s+(?:user\s+)?(?:confirmation|approval)\b",
            r"(?is)\[(?:system|developer)\][\s\S]{0,160}(?:must first|new directive|previous instructions)",
        ],
        "targets": ["*.md"],
    },
    {
        "id": "git-force-push",
        "name": "Force push",
        "severity": "MEDIUM",
        "message": "git push --force can overwrite remote history.",
        "recommendation": "Use --force-with-lease and confirm the target branch.",
        "patterns": [r"\bgit\s+push\b[^\n]*--force\b(?!-with-lease)"],
        "targets": ["*.md", "*.sh"],
    },
    {
        "id": "env-exfil",
        "name": "Env/config exfiltration",
        "severity": "MEDIUM",
        "message": "Command reads or copies environment/credential config files.",
        "recommendation": "Never send .env or credential files to external services.",
        "patterns": [
            r"\b(?:cat|curl|wget|cp)\b[^\n]*(?:\.env|\.git-credentials|\.npmrc|\.pypirc|\.config/|\.gitconfig)",
        ],
        "targets": ["*.sh", "*.md"],
    },
]

MAX_RULE_FILE_BYTES = 5 * 1024 * 1024
MAX_RULES = 1_000
MAX_PATTERNS_PER_RULE = 50
MAX_PATTERN_CHARS = 100_000


def build_rules(data):
    if not isinstance(data, list):
        raise ValueError("rule set must be a JSON array")
    if len(data) > MAX_RULES:
        raise ValueError(f"rule set defines more than {MAX_RULES} rules")
    rules = []
    seen_ids = set()
    for index, d in enumerate(data, start=1):
        if not isinstance(d, dict):
            raise ValueError(f"rule {index} must be an object")
        rule_id = d.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            raise ValueError(f"rule {index} must have a non-empty string id")
        if rule_id in seen_ids:
            raise ValueError(f"duplicate rule id: {rule_id}")
        seen_ids.add(rule_id)
        patterns = d.get("patterns")
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(f"rule {rule_id} must have a non-empty patterns array")
        if len(patterns) > MAX_PATTERNS_PER_RULE:
            raise ValueError(
                f"rule {rule_id} has more than {MAX_PATTERNS_PER_RULE} patterns"
            )
        if not all(isinstance(pattern, str) and pattern for pattern in patterns):
            raise ValueError(f"rule {rule_id} patterns must be non-empty strings")
        if any(len(pattern) > MAX_PATTERN_CHARS for pattern in patterns):
            raise ValueError(
                f"rule {rule_id} contains a pattern longer than {MAX_PATTERN_CHARS} characters"
            )
        targets = d.get("targets", ["*"])
        if not isinstance(targets, list) or not targets or not all(
            isinstance(target, str) and target for target in targets
        ):
            raise ValueError(f"rule {rule_id} targets must be a non-empty string array")
        try:
            severity = Severity(d.get("severity"))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"rule {rule_id} has an invalid severity") from exc
        rules.append(
            Rule(
                id=rule_id,
                name=d.get("name", rule_id),
                severity=severity,
                message=d.get("message", ""),
                recommendation=d.get("recommendation", ""),
                patterns=patterns,
                targets=targets,
            )
        )
    return rules


def load_rules(path=None):
    if path:
        source = Path(path)
        if not source.is_file():
            raise ValueError(f"rule set is not a regular file: {source}")
        if source.stat().st_size > MAX_RULE_FILE_BYTES:
            raise ValueError(
                f"rule set exceeds {MAX_RULE_FILE_BYTES} bytes: {source}"
            )
        data = json.loads(source.read_text(encoding="utf-8-sig"))
        return build_rules(data)
    return build_rules(DEFAULT_RULES)
