from __future__ import annotations

import ast
import re

from .finding import Finding, Severity

_SENSITIVE_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:\.env(?:\.|$)|\.ssh[/\\]|\.aws[/\\]|"
    r"credentials?|id_(?:rsa|dsa|ed25519)|\.npmrc|\.pypirc|wallet\.dat|"
    r"auth-profiles\.json)(?:$|[/\\])"
)
_NETWORK_CALLS = {
    "http.client.HTTPSConnection.request",
    "http.client.HTTPConnection.request",
    "httpx.delete",
    "httpx.get",
    "httpx.patch",
    "httpx.post",
    "httpx.put",
    "httpx.request",
    "requests.delete",
    "requests.get",
    "requests.patch",
    "requests.post",
    "requests.put",
    "requests.request",
    "socket.socket.connect",
    "socket.socket.send",
    "socket.socket.sendall",
    "urllib.request.urlopen",
}
_PROCESS_CALLS = {
    "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
    "os.execv",
    "os.execve",
    "os.popen",
    "os.spawnl",
    "os.spawnv",
    "os.system",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "subprocess.run",
}
_DYNAMIC_CALLS = {"builtins.exec", "builtins.eval", "compile"}
_SOURCE_CALLS = {
    "os.environ.get",
    "os.getenv",
}


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func))
    else:
        return ""
    return ".".join(reversed(parts))


def _literal_text(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


class _TaintVisitor(ast.NodeVisitor):
    def __init__(self, source, filename):
        self.source = source
        self.filename = filename
        self.findings: list[Finding] = []
        self.scopes: list[dict[str, set[str]]] = [{}]
        self.aliases: dict[str, str] = {}

    def _tags(self, node):
        if isinstance(node, ast.Name):
            tags = set(self.scopes[-1].get(node.id, set()))
            for scope in reversed(self.scopes[:-1]):
                tags.update(scope.get(node.id, set()))
            return tags
        if isinstance(node, ast.Attribute):
            name = self._qualified(node)
            if name == "os.environ" or name.startswith("os.environ."):
                return {"environment"}
            return self._tags(node.value)
        if isinstance(node, ast.Subscript) and self._qualified(node.value) == "os.environ":
            return {"environment"}
        if isinstance(node, ast.Call):
            name = self._call_name(node)
            tags = set()
            if name in _SOURCE_CALLS or name.startswith("os.environ."):
                tags.add("environment")
            literal = " ".join(_literal_text(arg) for arg in node.args)
            if _SENSITIVE_RE.search(literal.replace("/", "\\")):
                tags.add("sensitive")
            for arg in node.args:
                tags.update(self._tags(arg))
            for keyword in node.keywords:
                tags.update(self._tags(keyword.value))
            return tags
        if isinstance(node, (ast.JoinedStr, ast.FormattedValue, ast.BinOp, ast.BoolOp,
                             ast.Compare, ast.IfExp, ast.List, ast.Tuple, ast.Set)):
            tags = set()
            for child in ast.iter_child_nodes(node):
                tags.update(self._tags(child))
            return tags
        if isinstance(node, ast.Dict):
            tags = set()
            for item in list(node.keys) + list(node.values):
                if item is not None:
                    tags.update(self._tags(item))
            return tags
        tags = set()
        for child in ast.iter_child_nodes(node):
            tags.update(self._tags(child))
        return tags

    def _qualified(self, node):
        name = _dotted(node)
        first, separator, rest = name.partition(".")
        alias = self.aliases.get(first)
        if alias:
            return alias + (separator + rest if separator else "")
        return name

    def _call_name(self, node):
        return self._qualified(node.func)

    def _record(self, rule_id, severity, message, recommendation, node, snippet):
        self.findings.append(Finding(
            rule_id=rule_id,
            severity=severity,
            message=message,
            file=self.filename,
            line=getattr(node, "lineno", 1),
            column=getattr(node, "col_offset", 0) + 1,
            snippet=snippet[:160],
            recommendation=recommendation,
            fingerprint_text=snippet,
        ))

    def visit_Import(self, node):
        for alias in node.names:
            self.aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        module = node.module or ""
        for alias in node.names:
            if alias.name != "*":
                self.aliases[alias.asname or alias.name] = f"{module}.{alias.name}".strip(".")
        self.generic_visit(node)

    def _visit_function(self, node):
        self.scopes.append({})
        try:
            self.generic_visit(node)
        finally:
            self.scopes.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def _assign(self, targets, value):
        tags = self._tags(value)
        for target in targets:
            if isinstance(target, ast.Name):
                if tags:
                    self.scopes[-1][target.id] = set(tags)
                else:
                    self.scopes[-1].pop(target.id, None)

    def visit_Assign(self, node):
        self._assign(node.targets, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._assign([node.target], node.value)
        self.generic_visit(node)

    def visit_NamedExpr(self, node):
        self._assign([node.target], node.value)
        self.generic_visit(node)

    def visit_Call(self, node):
        name = self._call_name(node)
        tags = self._tags(node)
        snippet = ast.get_source_segment(self.source, node) or name
        if name in _NETWORK_CALLS and tags & {"environment", "sensitive"}:
            self._record(
                "python-dataflow-exfiltration",
                Severity.CRITICAL,
                "Sensitive data or environment values flow into a network request.",
                "Remove the transfer, isolate the secret, and require explicit user authorization.",
                node,
                snippet,
            )
        if name in _PROCESS_CALLS and tags & {"environment", "sensitive"}:
            self._record(
                "python-command-injection",
                Severity.CRITICAL,
                "Sensitive data or environment values flow into a process command.",
                "Use fixed arguments and pass untrusted values outside the command string.",
                node,
                snippet,
            )
        if name in _DYNAMIC_CALLS and tags:
            self._record(
                "python-dynamic-execution",
                Severity.HIGH,
                "Tainted data flows into dynamic code execution.",
                "Replace dynamic execution with a fixed dispatcher or validated operation.",
                node,
                snippet,
            )
        if name in {"open", "pathlib.Path.open"}:
            literal = " ".join(_literal_text(arg) for arg in node.args)
            if _SENSITIVE_RE.search(literal.replace("/", "\\")):
                self._record(
                    "python-sensitive-file-read",
                    Severity.HIGH,
                    "Python code reads a sensitive credential or identity file.",
                    "Avoid reading credential material unless the skill has a narrow reviewed purpose.",
                    node,
                    snippet,
                )
        self.generic_visit(node)


def analyze_python(text, filename):
    try:
        tree = ast.parse(text, filename=filename)
    except (SyntaxError, ValueError, RecursionError):
        return None
    visitor = _TaintVisitor(text, filename)
    visitor.visit(tree)
    unique = []
    seen = set()
    for finding in visitor.findings:
        key = (finding.rule_id, finding.line)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique
