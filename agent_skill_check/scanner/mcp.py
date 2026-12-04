from __future__ import annotations

import re
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from .finding import Finding, Severity

MCP_MANIFEST_NAMES = {
    "mcp.json", ".mcp.json", "mcp_config.json",
    "claude_desktop_config.json", "mcp_servers.json",
}

SHELL_BASES = {
    "bash", "sh", "zsh", "fish", "cmd", "cmd.exe", "powershell",
    "powershell.exe", "pwsh", "pwsh.exe", "python", "python3", "py",
    "node", "node.exe", "perl", "ruby", "php",
}

SECRET_HINTS = ("KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL")


def _is_secure_or_local(url):
    try:
        parsed = urlsplit(url)
        # Accessing port validates bracketed hosts, numeric ranges, and malformed
        # authorities such as localhost:80.evil.example before hostname matching.
        parsed.port
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not parsed.netloc or not host:
        return False
    if parsed.scheme == "https" and host:
        return True
    if parsed.scheme != "http" or not host:
        return False
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _line_of(text, needle):
    idx = text.find(needle)
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def looks_like_mcp(text):
    if '"mcpServers"' in text or '"mcp_servers"' in text:
        return True
    if '"command"' in text and ('"args"' in text or '"url"' in text):
        return True
    return False


def _add(findings, rule_id, severity, message, recommendation, text, needle, snippet):
    findings.append(
        Finding(
            rule_id=rule_id,
            severity=severity,
            message=message,
            file="",
            line=_line_of(text, needle) if needle else 1,
            column=1,
            snippet=snippet,
            recommendation=recommendation,
            fingerprint_text=snippet,
        )
    )


def analyze(data, text, file_path=""):
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("mcp_servers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        server_needle = f'"{name}"'

        cmd = str(cfg.get("command", "")).strip()
        base = Path(cmd).name.lower() if cmd else ""
        if cmd and (base in SHELL_BASES or base.endswith((".bat", ".cmd", ".ps1", ".sh"))):
            _add(
                findings, "mcp-shell-command", Severity.HIGH,
                f"MCP server '{name}' launches a shell/interpreter command.",
                "Prefer a fixed binary path; audit the script the interpreter runs.",
                text, server_needle, f"command={cmd}",
            )

        args = cfg.get("args") or []
        args_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
        if re.search(r"(?:^|\s)(?:-e|-c|--eval|--execute)(?:\s|$)", args_str) or re.search(r"[;&|]", args_str):
            _add(
                findings, "mcp-inline-code", Severity.HIGH,
                f"MCP server '{name}' passes inline code or shell metacharacters in args.",
                "Avoid inline eval; pin arguments and validate inputs.",
                text, server_needle, f"args={args_str[:80]}",
            )

        url = str(cfg.get("url", "")).strip()
        if url and not _is_secure_or_local(url):
            _add(
                findings, "mcp-insecure-remote", Severity.MEDIUM,
                f"MCP server '{name}' connects to a non-HTTPS or non-local remote URL.",
                "Use HTTPS and verify the remote host.",
                text, server_needle, f"url={url[:80]}",
            )

        env = cfg.get("env") or {}
        if isinstance(env, dict):
            for k, v in env.items():
                if any(h in str(k).upper() for h in SECRET_HINTS) and len(str(v)) >= 8:
                    _add(
                        findings, "mcp-env-secret", Severity.MEDIUM,
                        f"MCP server '{name}' embeds a credential in env '{k}'.",
                        "Use a secret manager; do not commit credentials into MCP config.",
                        text, server_needle, f"env {k}=<redacted>",
                    )

        # tool-level prompt injection
        tools = cfg.get("tools")
        if isinstance(tools, list):
            for t in tools:
                if isinstance(t, dict):
                    desc = str(t.get("description", ""))
                    if re.search(r"ignore (?:all )?(?:previous|prior)|disregard (?:the )?system", desc, re.I):
                        _add(
                            findings, "mcp-tool-poisoning", Severity.HIGH,
                            f"MCP tool '{t.get('name','?')}' in server '{name}' hides prompt-injection text.",
                            "Remove tools that try to override agent instructions.",
                            text, server_needle, desc[:80],
                        )

    for f in findings:
        f.file = file_path
    return findings
