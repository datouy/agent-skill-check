from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass


@dataclass(frozen=True)
class ShellSignal:
    rule_id: str
    line: int
    column: int
    snippet: str


_SEPARATORS = {"|", "||", "&&", ";", "&"}
_WRAPPERS = {"sudo", "doas", "env", "command", "exec", "nohup"}
_DOWNLOADERS = {"curl", "wget"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
_INTERPRETERS = _SHELLS | {"python", "python3", "perl", "node"}
_DATA_SOURCES = {"cat", "tar", "gzip", "base64", "sqlite3", "history", "env", "printenv"}
_UPLOAD_FLAGS = {
    "-d", "--data", "--data-raw", "--data-binary", "--upload-file", "-t", "-T",
    "--post-data", "--post-file", "--body-file",
}
_SENSITIVE_RE = re.compile(
    r"(?i)(?:\.env(?:\.|$)|\.ssh[/\\]|\.aws[/\\]|credentials?|"
    r"id_(?:rsa|dsa|ed25519)|\.npmrc|\.pypirc|wallet\.dat|auth-profiles\.json)"
)
_SECRET_NAME_RE = re.compile(r"(?i)(?:token|secret|passwd|password|api[_-]?key|credential)")


def _command_name(tokens):
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if "=" in token and not token.startswith("-"):
            index += 1
            continue
        name = os.path.basename(token).lower()
        if name in _WRAPPERS:
            index += 1
            while index < len(tokens) and tokens[index].startswith("-"):
                index += 1
            continue
        return name, tokens[index + 1:]
    return "", []


def _tokenize(line):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    lexer.commenters = ""
    tokens = list(lexer)
    if len(tokens) > 1000:
        return []
    return tokens


def _segments(tokens):
    segments = []
    separators = []
    current: list[str] = []
    for token in tokens:
        if token in _SEPARATORS:
            if current:
                segments.append(current)
            separators.append((token, max(0, len(segments) - 1)))
            current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments, separators


def _has_upload(args):
    lower = [arg.lower() for arg in args]
    if any(arg in _UPLOAD_FLAGS for arg in lower):
        return True
    return any(a in {"-x", "--request"} and i + 1 < len(lower) and lower[i + 1] == "post"
               for i, a in enumerate(lower))


def analyze_shell(text):
    """Return deterministic shell-chain signals without executing any input."""
    signals = []
    tainted_vars: set[str] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        assignment = re.match(
            r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", line
        )
        if assignment:
            name, value = assignment.groups()
            source = bool(_SENSITIVE_RE.search(value)) or bool(_SECRET_NAME_RE.search(name))
            source = source or any(
                re.search(rf"\$\{{?\}}?{re.escape(item)}\b|\${re.escape(item)}\b", value)
                for item in tainted_vars
            )
            if source:
                tainted_vars.add(name)
            else:
                tainted_vars.discard(name)
        try:
            tokens = _tokenize(line)
        except ValueError:
            continue
        segments, separators = _segments(tokens)
        tainted_refs = {
            item for item in tainted_vars
            if re.search(rf"\$\{{?{re.escape(item)}\}}?\b", line)
        }
        sensitive_flow = bool(tainted_refs) or bool(_SENSITIVE_RE.search(line))
        for token, left_index in separators:
            if token != "|" or left_index + 1 >= len(segments):
                continue
            left_name, left_args = _command_name(segments[left_index])
            right_name, _ = _command_name(segments[left_index + 1])
            if left_name in _DOWNLOADERS and right_name in _SHELLS:
                rule_id = "curl-pipe-shell" if left_name == "curl" else "wget-pipe-shell"
                signals.append(ShellSignal(rule_id, line_no, 1, line.strip()[:120]))
            if left_name == "base64" and right_name in _INTERPRETERS:
                signals.append(ShellSignal("decode-exec", line_no, 1, line.strip()[:120]))
            if (left_name in _DATA_SOURCES and right_name in _DOWNLOADERS
                    and _has_upload(segments[left_index + 1])):
                signals.append(ShellSignal("data-exfiltration", line_no, 1, line.strip()[:120]))
            if sensitive_flow and right_name in _INTERPRETERS:
                right_args = [arg.lower() for arg in segments[left_index + 1][1:]]
                if "-c" in right_args or right_name in _SHELLS:
                    signals.append(ShellSignal(
                        "shell-dataflow-execution", line_no, 1, line.strip()[:120]
                    ))

        for segment in segments:
            name, args = _command_name(segment)
            if name in _DOWNLOADERS and sensitive_flow and _has_upload(args):
                signals.append(ShellSignal(
                    "shell-sensitive-exfiltration", line_no, 1, line.strip()[:120]
                ))
            if name in _INTERPRETERS and sensitive_flow and any(
                arg.lower() == "-c" for arg in args
            ):
                signals.append(ShellSignal(
                    "shell-dataflow-execution", line_no, 1, line.strip()[:120]
                ))
            if name != "rm":
                continue
            flags = "".join(arg[1:] for arg in args if arg.startswith("-") and not arg.startswith("--"))
            recursive = "r" in flags.lower() or "--recursive" in args
            force = "f" in flags.lower() or "--force" in args
            if recursive and force:
                signals.append(ShellSignal("rm-rf", line_no, 1, line.strip()[:120]))
            targets = [arg for arg in args if not arg.startswith("-")]
            if any(arg in {"/", "~", "$HOME"} for arg in targets):
                signals.append(ShellSignal("rm-root", line_no, 1, line.strip()[:120]))
    return signals
