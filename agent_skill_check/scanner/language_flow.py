from __future__ import annotations

import re
from dataclasses import dataclass

from .finding import Finding, Severity

_SENSITIVE_RE = re.compile(
    r"(?i)(?:\.env(?:\.|$)|\.ssh[/\\]|\.aws[/\\]|credentials?|"
    r"id_(?:rsa|dsa|ed25519)|\.npmrc|\.pypirc|wallet\.dat|auth-profiles\.json)"
)
_JS_NETWORK_SINKS = {
    "fetch",
    "WebSocket",
    "axios.get",
    "axios.post",
    "axios.put",
    "axios.patch",
    "axios.request",
    "got",
    "http.get",
    "http.request",
    "https.get",
    "https.request",
    "ky.get",
    "ky.post",
    "net.connect",
    "tls.connect",
}
_JS_PROCESS_SINKS = {
    "exec",
    "execFile",
    "execFileSync",
    "execSync",
    "fork",
    "spawn",
    "spawnSync",
    "Bun.spawn",
    "Deno.run",
    "child_process.exec",
    "child_process.execSync",
    "child_process.spawn",
    "child_process.spawnSync",
}
_JS_DYNAMIC_SINKS = {"eval", "Function"}
_IDENT_START = re.compile(r"[A-Za-z_$]")
_IDENT_PART = re.compile(r"[A-Za-z0-9_$]")


@dataclass(frozen=True)
class _Token:
    value: str
    line: int
    column: int
    kind: str


def _line_col(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    column = index - text.rfind("\n", 0, index)
    return line, column


def _lex_javascript(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    index = 0
    line = 1
    column = 1
    punctuation = "{}[]();,:.?+-*/%<>=!&|^~"
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if char in " \t\r":
            index += 1
            column += 1
            continue
        if char == "\n":
            index += 1
            line += 1
            column = 1
            continue
        if char == "/" and next_char == "/":
            end = text.find("\n", index)
            index = len(text) if end < 0 else end
            continue
        if char == "/" and next_char == "*":
            end = text.find("*/", index + 2)
            if end < 0:
                raise ValueError("unterminated block comment")
            consumed = text[index:end + 2]
            newlines = consumed.count("\n")
            if newlines:
                line += newlines
                column = len(consumed.rsplit("\n", 1)[-1]) + 1
            else:
                column += len(consumed)
            index = end + 2
            continue
        if char == "#" and index == 0 and next_char == "!":
            end = text.find("\n", index)
            index = len(text) if end < 0 else end
            continue
        if char in "'\"`":
            start_line, start_column = line, column
            quote = char
            start = index
            index += 1
            column += 1
            escaped = False
            while index < len(text):
                current = text[index]
                if current == "\n":
                    line += 1
                    column = 1
                else:
                    column += 1
                if current == quote and not escaped:
                    index += 1
                    break
                escaped = current == "\\" and not escaped
                if current != "\\":
                    escaped = False
                index += 1
            else:
                raise ValueError("unterminated string")
            tokens.append(_Token(text[start:index], start_line, start_column, "string"))
            continue
        if _IDENT_START.match(char):
            start = index
            start_column = column
            index += 1
            column += 1
            while index < len(text) and _IDENT_PART.match(text[index]):
                index += 1
                column += 1
            tokens.append(_Token(text[start:index], line, start_column, "ident"))
            continue
        if char.isdigit():
            start = index
            start_column = column
            while index < len(text) and (text[index].isalnum() or text[index] in "._"):
                index += 1
                column += 1
            tokens.append(_Token(text[start:index], line, start_column, "number"))
            continue
        if char in punctuation:
            value = char
            if index + 1 < len(text) and text[index:index + 2] in {
                "==", "!=", "<=", ">=", "&&", "||", "??", "=>", "+=", "-=", "*=", "/=", "++", "--", "?."
            }:
                value = text[index:index + 2]
            tokens.append(_Token(value, line, column, "punct"))
            index += len(value)
            column += len(value)
            continue
        raise ValueError(f"unsupported JavaScript token: {char!r}")

    return tokens


def _matching_index(tokens: list[_Token], start: int, opening: str, closing: str) -> int:
    depth = 0
    for index in range(start, len(tokens)):
        if tokens[index].value == opening:
            depth += 1
        elif tokens[index].value == closing:
            depth -= 1
            if depth == 0:
                return index
    return -1


def _expression_tainted(tokens: list[_Token], start: int, end: int, tainted: set[str]) -> bool:
    segment = tokens[start:end]
    values = [token.value for token in segment]
    for index, token in enumerate(segment[:-1]):
        if token.value == "process" and segment[index + 1].value == ".":
            if index + 2 < len(segment) and segment[index + 2].value == "env":
                return True
        if token.value == "document" and segment[index + 1].value == ".":
            if index + 2 < len(segment) and segment[index + 2].value == "cookie":
                return True
    if any(token.kind == "ident" and token.value in tainted for token in segment):
        return True
    literal = " ".join(values)
    return bool(_SENSITIVE_RE.search(literal.replace("/", "\\")))


def _call_path(tokens: list[_Token], end: int) -> str:
    parts = [tokens[end].value]
    index = end - 1
    while index >= 1 and tokens[index].value == "." and tokens[index - 1].kind == "ident":
        parts.append(tokens[index - 1].value)
        index -= 2
    return ".".join(reversed(parts))


def _js_finding(text: str, rule_id: str, line: int, column: int, message: str) -> Finding:
    lines = text.splitlines()
    snippet = lines[line - 1].strip()[:160] if 0 < line <= len(lines) else message
    return Finding(
        rule_id=rule_id,
        severity=Severity.CRITICAL,
        message=message,
        file="",
        line=line,
        column=column,
        snippet=snippet,
        fingerprint_text=snippet,
    )


def analyze_javascript(text: str, filename: str) -> list[Finding] | None:
    try:
        tokens = _lex_javascript(text)
    except ValueError:
        return None
    tainted: set[str] = set()
    findings: list[Finding] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.value in {"const", "let", "var"} and index + 2 < len(tokens):
            name = tokens[index + 1]
            cursor = index + 2
            if name.kind == "ident" and tokens[cursor].value == ":":
                while cursor < len(tokens) and tokens[cursor].value not in {"=", ";"}:
                    cursor += 1
            if cursor < len(tokens) and name.kind == "ident" and tokens[cursor].value == "=":
                end = cursor + 1
                depth = 0
                while end < len(tokens):
                    value = tokens[end].value
                    if value in {"(", "[", "{"}:
                        depth += 1
                    elif value in {")", "]", "}"}:
                        depth = max(0, depth - 1)
                    if depth == 0 and value in {";", "}"}:
                        break
                    if depth == 0 and end > cursor and tokens[end].line > tokens[cursor].line:
                        break
                    end += 1
                if _expression_tainted(tokens, cursor + 1, end, tainted):
                    tainted.add(name.value)
                else:
                    tainted.discard(name.value)
        if (
            token.kind == "ident"
            and index + 1 < len(tokens)
            and tokens[index + 1].value == "="
            and (index == 0 or tokens[index - 1].value != ".")
        ):
            end = index + 2
            depth = 0
            while end < len(tokens):
                value = tokens[end].value
                if value in {"(", "[", "{"}:
                    depth += 1
                elif value in {")", "]", "}"}:
                    depth = max(0, depth - 1)
                if depth == 0 and value in {";", "}"}:
                    break
                if depth == 0 and end > index + 1 and tokens[end].line > token.line:
                    break
                end += 1
            if _expression_tainted(tokens, index + 2, end, tainted):
                tainted.add(token.value)
            else:
                tainted.discard(token.value)
        if token.kind == "ident" and token.value == "Function" and index + 1 < len(tokens):
            if tokens[index + 1].value == "(":
                end = _matching_index(tokens, index + 1, "(", ")")
                if end > index and _expression_tainted(tokens, index + 2, end, tainted):
                    findings.append(_js_finding(
                        text,
                        "javascript-dynamic-execution",
                        token.line,
                        token.column,
                        "Sensitive or environment-derived data reaches new Function().",
                    ))
        if token.kind == "ident" and index + 1 < len(tokens) and tokens[index + 1].value == "(":
            path = _call_path(tokens, index)
            end = _matching_index(tokens, index + 1, "(", ")")
            if end > index and _expression_tainted(tokens, index + 2, end, tainted):
                if path in _JS_NETWORK_SINKS:
                    findings.append(_js_finding(
                        text,
                        "javascript-dataflow-exfiltration",
                        token.line,
                        token.column,
                        "Sensitive or environment-derived data flows into a network request.",
                    ))
                elif path in _JS_PROCESS_SINKS:
                    findings.append(_js_finding(
                        text,
                        "javascript-command-injection",
                        token.line,
                        token.column,
                        "Sensitive or environment-derived data flows into a process command.",
                    ))
                elif path in _JS_DYNAMIC_SINKS:
                    findings.append(_js_finding(
                        text,
                        "javascript-dynamic-execution",
                        token.line,
                        token.column,
                        "Sensitive or environment-derived data reaches dynamic execution.",
                    ))
        index += 1
    unique = []
    seen = set()
    for finding in findings:
        key = (finding.rule_id, finding.line)
        if key in seen:
            continue
        seen.add(key)
        finding.file = filename
        unique.append(finding)
    return unique


def _strip_powershell_comments(text: str) -> str:
    output: list[str] = []
    index = 0
    block = False
    quote = ""
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if block:
            if char == "#" and next_char == ">":
                output.extend("  ")
                block = False
                index += 2
                continue
            output.append("\n" if char == "\n" else " ")
            index += 1
            continue
        if quote:
            output.append(char)
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "'\"":
            quote = char
            output.append(char)
            index += 1
            continue
        if char == "<" and next_char == "#":
            output.extend("  ")
            block = True
            index += 2
            continue
        if char == "#":
            end = text.find("\n", index)
            if end < 0:
                output.extend(" " * (len(text) - index))
                break
            output.extend(" " * (end - index))
            index = end
            continue
        output.append(char)
        index += 1
    return "".join(output)


def _powershell_statements(text: str) -> list[tuple[int, str]]:
    stripped = _strip_powershell_comments(text)
    statements: list[tuple[int, str]] = []
    current: list[str] = []
    start_line = 1
    for line_no, line in enumerate(stripped.splitlines(), start=1):
        if not current:
            start_line = line_no
        current.append(line.rstrip())
        if line.rstrip().endswith((";", "`", "|")) or line.rstrip().endswith("{"):
            continue
        statements.append((start_line, " ".join(current)))
        current = []
    if current:
        statements.append((start_line, " ".join(current)))
    return statements


def analyze_powershell(text: str, filename: str) -> list[Finding]:
    tainted: set[str] = set()
    findings: list[Finding] = []
    for line_no, statement in _powershell_statements(text):
        assignment = re.match(r"^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", statement, re.I)
        if assignment:
            name, value = assignment.group(1), assignment.group(2)
            source = "$env:" in value.lower() or bool(_SENSITIVE_RE.search(value))
            source = source or any(
                re.search(rf"\${re.escape(item)}\b", value, re.I) for item in tainted
            )
            if source:
                tainted.add(name)
            else:
                tainted.discard(name)
        lower = statement.lower()
        uses_taint = any(
            re.search(rf"\${re.escape(item)}\b", statement, re.I) for item in tainted
        ) or "$env:" in lower or bool(_SENSITIVE_RE.search(statement))
        if not uses_taint:
            continue
        rule_id = None
        message = ""
        if re.search(r"\b(invoke-expression|iex)\b", lower) or re.search(
            r"\b(start-process)\b[^\n]*(\$env:|\$[a-z_])", lower
        ):
            rule_id = "powershell-dataflow-execution"
            message = "PowerShell passes sensitive or environment-derived data to execution."
        elif re.search(
            r"\b(invoke-restmethod|invoke-webrequest|curl|wget)\b", lower
        ) and re.search(r"(?:-body|-infile|-outfile|\|)\b", lower):
            rule_id = "powershell-dataflow-exfiltration"
            message = "PowerShell sends sensitive or environment-derived data over the network."
        if rule_id:
            snippet = statement.strip()[:160]
            findings.append(Finding(
                rule_id=rule_id,
                severity=Severity.CRITICAL,
                message=message,
                file=filename,
                line=line_no,
                column=1,
                snippet=snippet,
                fingerprint_text=snippet,
            ))
    return findings
