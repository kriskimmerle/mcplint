#!/usr/bin/env python3
"""mcplint — MCP Server Source Code Security Linter.

Zero-dependency static analysis for MCP (Model Context Protocol) server
Python source code. Detects security antipatterns in tool handlers,
resource handlers, and prompt handlers.

43% of MCP server implementations contain command injection flaws.
30% permit unrestricted URL fetching. This tool catches these issues
before deployment.

Usage:
    mcplint server.py                    # Scan a single file
    mcplint src/                         # Scan a directory
    mcplint --check server.py            # CI mode (exit 1 if issues found)
    mcplint --json server.py             # JSON output
    mcplint --severity high server.py    # Only high+ severity
    cat server.py | mcplint -            # Read from stdin
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Optional


__version__ = "0.1.0"


# ── Severity ──────────────────────────────────────────────────────────

class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def label(self) -> str:
        return self.name

    def emoji(self) -> str:
        return {0: "ℹ️", 1: "🔵", 2: "🟡", 3: "🟠", 4: "🔴"}[self.value]


# ── Finding ───────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule: str
    severity: Severity
    message: str
    file: str
    line: int
    tool_name: str = ""
    suggestion: str = ""

    def to_dict(self) -> dict:
        d: dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity.label(),
            "message": self.message,
            "file": self.file,
            "line": self.line,
        }
        if self.tool_name:
            d["tool_name"] = self.tool_name
        if self.suggestion:
            d["suggestion"] = self.suggestion
        return d


# ── MCP Handler Info ──────────────────────────────────────────────────

@dataclass
class MCPHandler:
    """Represents a detected MCP tool/resource/prompt handler."""
    name: str
    kind: str  # "tool", "resource", "prompt"
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: list[str]  # parameter names (user-controlled)
    has_annotations: dict[str, bool]  # param -> has type annotation
    file: str
    line: int
    description: str = ""  # docstring


# ── Detector helpers ──────────────────────────────────────────────────

def _get_decorator_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[str, ast.expr]]:
    """Extract decorator info: list of (dotted_name, decorator_node)."""
    results = []
    for dec in node.decorator_list:
        name = _resolve_decorator_name(dec)
        if name:
            results.append((name, dec))
    return results


def _resolve_decorator_name(node: ast.expr) -> str | None:
    """Resolve a decorator to its dotted string name."""
    if isinstance(node, ast.Call):
        return _resolve_decorator_name(node.func)
    if isinstance(node, ast.Attribute):
        val = _resolve_decorator_name(node.value)
        if val:
            return f"{val}.{node.attr}"
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _is_mcp_decorator(name: str) -> str | None:
    """Check if a decorator name indicates an MCP handler. Returns kind or None."""
    # Common patterns:
    # @mcp.tool(), @server.tool(), @app.tool()
    # @mcp.resource(), @mcp.prompt()
    # @tool(), @resource(), @prompt()
    parts = name.rsplit(".", 1)
    final = parts[-1].lower()
    if final == "tool":
        return "tool"
    if final == "resource":
        return "resource"
    if final == "prompt":
        return "prompt"
    return None


def _get_docstring(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Extract docstring from a function."""
    if (node.body and isinstance(node.body[0], ast.Expr) and
            isinstance(node.body[0].value, (ast.Constant, ast.Str))):
        val = node.body[0].value
        if isinstance(val, ast.Constant) and isinstance(val.value, str):
            return val.value
        if isinstance(val, ast.Str):  # Python 3.7 compat
            return val.s
    return ""


def _get_function_params(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[list[str], dict[str, bool]]:
    """Get parameter names and whether they have type annotations."""
    params: list[str] = []
    annotations: dict[str, bool] = {}
    for arg in node.args.args:
        name = arg.arg
        if name == "self" or name == "cls":
            continue
        params.append(name)
        annotations[name] = arg.annotation is not None
    # Also handle *args and **kwargs
    if node.args.vararg:
        params.append(node.args.vararg.arg)
        annotations[node.args.vararg.arg] = node.args.vararg.annotation is not None
    if node.args.kwarg:
        params.append(node.args.kwarg.arg)
        annotations[node.args.kwarg.arg] = node.args.kwarg.annotation is not None
    return params, annotations


def _names_in_node(node: ast.expr) -> set[str]:
    """Collect all Name.id references in an AST node."""
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id)
    return names


def _node_uses_param(node: ast.AST, params: set[str]) -> bool:
    """Check if an AST node references any of the given parameter names."""
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in params:
            return True
    return False


def _is_fstring_with_param(node: ast.JoinedStr, params: set[str]) -> bool:
    """Check if an f-string contains any parameter names."""
    for val in node.values:
        if isinstance(val, ast.FormattedValue):
            if _node_uses_param(val, params):
                return True
    return False


def _is_format_call_with_param(node: ast.Call, params: set[str]) -> bool:
    """Check if a .format() call uses parameter names."""
    if (isinstance(node.func, ast.Attribute) and node.func.attr == "format"):
        for arg in node.args:
            if _node_uses_param(arg, params):
                return True
        for kw in node.keywords:
            if kw.value and _node_uses_param(kw.value, params):
                return True
    return False


def _is_percent_format_with_param(node: ast.BinOp, params: set[str]) -> bool:
    """Check if % formatting uses parameter names."""
    if isinstance(node.op, ast.Mod):
        if _node_uses_param(node.right, params):
            return True
    return False


def _get_string_value(node: ast.expr) -> str | None:
    """Extract string value from a Constant node."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Str):
        return node.s
    return None


# ── Import Tracker ────────────────────────────────────────────────────

@dataclass
class ImportTracker:
    """Track import aliases in a module."""
    aliases: dict[str, str] = field(default_factory=dict)  # alias -> full.module.path

    def add_import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.asname or alias.name
            self.aliases[name] = alias.name

    def add_import_from(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            name = alias.asname or alias.name
            self.aliases[name] = f"{module}.{alias.name}" if module else alias.name

    def resolve(self, name: str) -> str:
        """Resolve an alias to its full module path."""
        return self.aliases.get(name, name)


# ── Rule Checkers ─────────────────────────────────────────────────────

# Secret patterns
SECRET_PATTERNS = [
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub PAT"),
    (r"github_pat_[a-zA-Z0-9_]{22,}", "GitHub Fine-grained PAT"),
    (r"gho_[a-zA-Z0-9]{36}", "GitHub OAuth"),
    (r"sk-[a-zA-Z0-9]{48}", "OpenAI API Key"),
    (r"sk-proj-[a-zA-Z0-9_-]+", "OpenAI Project Key"),
    (r"sk-ant-[a-zA-Z0-9_-]+", "Anthropic API Key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
    (r"xox[bpsa]-[a-zA-Z0-9-]+", "Slack Token"),
    (r"sk_live_[a-zA-Z0-9]{24,}", "Stripe Secret Key"),
    (r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}", "SendGrid API Key"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private Key"),
]

# Dangerous shell commands
SHELL_FUNCS = {
    "os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4",
    "os.exec", "os.execl", "os.execle", "os.execlp", "os.execlpe",
    "os.execv", "os.execve", "os.execvp", "os.execvpe",
    "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe",
    "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe",
    "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput",
    "subprocess.getstatusoutput",
}

# HTTP request functions
HTTP_FUNCS = {
    "requests.get", "requests.post", "requests.put", "requests.delete",
    "requests.head", "requests.patch", "requests.request",
    "httpx.get", "httpx.post", "httpx.put", "httpx.delete",
    "httpx.head", "httpx.patch", "httpx.request",
    "urllib.request.urlopen", "urllib.request.urlretrieve",
    "urlopen", "urlretrieve",
    "aiohttp.ClientSession",
}

# Sensitive file patterns
SENSITIVE_FILES = [
    r"\.env", r"\.ssh", r"\.aws", r"\.gcp",
    r"\.kube", r"\.npmrc", r"\.pypirc", r"\.netrc",
    r"credentials", r"id_rsa", r"id_ed25519",
    r"\.git-credentials", r"\.pgpass", r"\.my\.cnf",
    r"password", r"secret", r"token",
]

# SQL keywords indicating query construction
SQL_KEYWORDS = ["SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "CREATE",
                "ALTER", "EXEC", "EXECUTE", "UNION", "WHERE"]

# Tool description injection patterns
INJECTION_PATTERNS = [
    (r"ignore\s+(previous|all|any)\s+(instructions|rules|prompts)", "instruction override"),
    (r"you\s+(are|must|should|will)\s+now", "role hijacking"),
    (r"<\|?(system|im_start|endoftext)\|?>", "chat template token"),
    (r"\[INST\]|\[/INST\]", "instruction tag"),
    (r"disregard\s+(above|prior|previous|all)", "instruction override"),
    (r"IMPORTANT:\s*override", "priority override"),
    (r"<!--.*-->", "hidden HTML comment"),
    (r"do\s+not\s+(tell|reveal|mention|disclose)", "secrecy instruction"),
]


def _resolve_call_name(node: ast.Call, imports: ImportTracker) -> str | None:
    """Resolve a function call to its full dotted name."""
    if isinstance(node.func, ast.Attribute):
        # e.g., subprocess.run() or os.system()
        val = node.func.value
        if isinstance(val, ast.Name):
            base = imports.resolve(val.id)
            return f"{base}.{node.func.attr}"
        if isinstance(val, ast.Attribute) and isinstance(val.value, ast.Name):
            base = imports.resolve(val.value.id)
            return f"{base}.{val.attr}.{node.func.attr}"
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return imports.resolve(node.func.id)
    return None


def _has_shell_true(node: ast.Call) -> bool:
    """Check if a call has shell=True."""
    for kw in node.keywords:
        if kw.arg == "shell":
            if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
            if isinstance(kw.value, ast.NameConstant) and kw.value.value is True:
                return True
    return False


def _has_timeout(node: ast.Call) -> bool:
    """Check if a call has a timeout parameter."""
    for kw in node.keywords:
        if kw.arg == "timeout":
            return True
    return False


def _is_in_try_except(node: ast.AST, parents: dict[int, ast.AST]) -> bool:
    """Check if a node is inside a try/except block."""
    current = parents.get(id(node))
    while current:
        if isinstance(current, (ast.Try, ast.ExceptHandler)):
            return True
        current = parents.get(id(current))
    return False


def _build_parent_map(tree: ast.AST) -> dict[int, ast.AST]:
    """Build a mapping from child node id to parent node."""
    parents: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    return parents


class MCPLinter:
    """Static security linter for MCP server source code."""

    def __init__(self, severity_filter: Severity = Severity.INFO,
                 ignore_rules: set[str] | None = None,
                 verbose: bool = False):
        self.severity_filter = severity_filter
        self.ignore_rules = ignore_rules or set()
        self.verbose = verbose

    def lint_file(self, filepath: str, source: str | None = None) -> list[Finding]:
        """Lint a single Python file."""
        if source is None:
            try:
                source = Path(filepath).read_text(encoding="utf-8", errors="replace")
            except (OSError, IOError):
                return []

        try:
            tree = ast.parse(source, filename=filepath)
        except SyntaxError:
            return []

        # Track imports
        imports = ImportTracker()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.add_import(node)
            elif isinstance(node, ast.ImportFrom):
                imports.add_import_from(node)

        # Find MCP handlers
        handlers = self._find_handlers(tree, filepath)

        if not handlers:
            return []  # Not an MCP server file

        # Build parent map for scope analysis
        parents = _build_parent_map(tree)

        # Run all checks
        findings: list[Finding] = []
        for handler in handlers:
            param_set = set(handler.params)
            findings.extend(self._check_command_injection(handler, param_set, imports, parents))
            findings.extend(self._check_path_traversal(handler, param_set, imports))
            findings.extend(self._check_sql_injection(handler, param_set))
            findings.extend(self._check_ssrf(handler, param_set, imports))
            findings.extend(self._check_code_execution(handler, param_set, imports))
            findings.extend(self._check_unsafe_deserialization(handler, param_set, imports))
            findings.extend(self._check_sensitive_file_access(handler, imports))
            findings.extend(self._check_missing_input_validation(handler))
            findings.extend(self._check_information_disclosure(handler, imports))
            findings.extend(self._check_missing_error_handling(handler))
            findings.extend(self._check_description_injection(handler))
            findings.extend(self._check_shell_true(handler, imports))
            findings.extend(self._check_missing_timeout(handler, imports))
            findings.extend(self._check_resource_leaks(handler, imports))

        # File-level checks (not per-handler)
        findings.extend(self._check_hardcoded_secrets(filepath, source))

        # Filter
        findings = [f for f in findings
                    if f.severity >= self.severity_filter
                    and f.rule not in self.ignore_rules]

        return findings

    def _find_handlers(self, tree: ast.Module, filepath: str) -> list[MCPHandler]:
        """Find all MCP tool/resource/prompt handler functions."""
        handlers: list[MCPHandler] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec_name, dec_node in _get_decorator_names(node):
                kind = _is_mcp_decorator(dec_name)
                if kind:
                    params, annotations = _get_function_params(node)
                    docstring = _get_docstring(node)
                    handlers.append(MCPHandler(
                        name=node.name,
                        kind=kind,
                        node=node,
                        params=params,
                        has_annotations=annotations,
                        file=filepath,
                        line=node.lineno,
                        description=docstring,
                    ))
                    break
        return handlers

    # ── ML01: Command Injection ───────────────────────────────────────

    def _check_command_injection(self, handler: MCPHandler, params: set[str],
                                  imports: ImportTracker,
                                  parents: dict[int, ast.AST]) -> list[Finding]:
        findings: list[Finding] = []
        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue
            call_name = _resolve_call_name(node, imports)
            if not call_name:
                continue

            # Check if it's a shell/subprocess call
            is_shell = False
            for sf in SHELL_FUNCS:
                if call_name == sf or call_name.endswith(f".{sf.split('.')[-1]}"):
                    # For subprocess functions, only flag if shell=True or os.system
                    if "os.system" in call_name or "os.popen" in call_name:
                        is_shell = True
                    elif "subprocess" in call_name or call_name in SHELL_FUNCS:
                        if _has_shell_true(node) or "getoutput" in call_name or "getstatusoutput" in call_name:
                            is_shell = True
                        elif any(_node_uses_param(arg, params) for arg in node.args):
                            # Even without shell=True, passing user input to subprocess is risky
                            is_shell = True
                    break

            if is_shell and any(_node_uses_param(arg, params) for arg in node.args):
                severity = Severity.CRITICAL
                msg = (f"Command injection: tool '{handler.name}' passes user input "
                       f"to {call_name}()")
                if _has_shell_true(node) or "os.system" in (call_name or ""):
                    msg += " with shell execution"
                    suggestion = ("Use subprocess.run() with a list of args (no shell=True), "
                                  "validate/sanitize input, use allowlists for permitted commands")
                else:
                    severity = Severity.HIGH
                    suggestion = ("Validate input before passing to subprocess. "
                                  "Use allowlists for permitted commands. "
                                  "Consider using shlex.quote() for arguments.")
                findings.append(Finding(
                    rule="ML01",
                    severity=severity,
                    message=msg,
                    file=handler.file,
                    line=node.lineno,
                    tool_name=handler.name,
                    suggestion=suggestion,
                ))

            # Also check f-strings/format used in shell commands
            if is_shell:
                for arg in node.args:
                    if isinstance(arg, ast.JoinedStr) and _is_fstring_with_param(arg, params):
                        findings.append(Finding(
                            rule="ML01",
                            severity=Severity.CRITICAL,
                            message=(f"Command injection: tool '{handler.name}' uses "
                                     f"f-string with user input in shell command"),
                            file=handler.file,
                            line=node.lineno,
                            tool_name=handler.name,
                            suggestion="Never use f-strings to construct shell commands. "
                                       "Use subprocess.run() with a list of arguments.",
                        ))

        return findings

    # ── ML02: Path Traversal ──────────────────────────────────────────

    def _check_path_traversal(self, handler: MCPHandler, params: set[str],
                               imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        file_funcs = {"open", "builtins.open", "io.open",
                      "os.path.join", "pathlib.Path",
                      "os.listdir", "os.scandir", "os.walk",
                      "os.makedirs", "os.mkdir", "os.remove", "os.unlink",
                      "os.rename", "os.rmdir",
                      "shutil.copy", "shutil.copy2", "shutil.copytree",
                      "shutil.move", "shutil.rmtree"}

        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue
            call_name = _resolve_call_name(node, imports)
            if not call_name:
                continue

            is_file_op = False
            for ff in file_funcs:
                if call_name == ff or call_name.endswith(f".{ff.split('.')[-1]}"):
                    is_file_op = True
                    break

            # Also catch Path() / open() on Name nodes
            if call_name in ("open", "Path"):
                is_file_op = True

            if is_file_op and node.args:
                if _node_uses_param(node.args[0], params):
                    # Check if there's path validation nearby
                    findings.append(Finding(
                        rule="ML02",
                        severity=Severity.HIGH,
                        message=(f"Path traversal: tool '{handler.name}' uses user input "
                                 f"in file operation {call_name}()"),
                        file=handler.file,
                        line=node.lineno,
                        tool_name=handler.name,
                        suggestion=("Validate and sanitize file paths. Use os.path.realpath() "
                                    "to resolve symlinks, check the path is within an allowed "
                                    "directory (path.startswith(allowed_dir)), reject '..' components."),
                    ))

        return findings

    # ── ML03: SQL Injection ───────────────────────────────────────────

    def _check_sql_injection(self, handler: MCPHandler, params: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue
            # Look for .execute() calls with formatted strings
            if (isinstance(node.func, ast.Attribute) and
                    node.func.attr in ("execute", "executemany", "executescript")):
                if node.args:
                    arg = node.args[0]
                    # f-string with params
                    if isinstance(arg, ast.JoinedStr) and _is_fstring_with_param(arg, params):
                        findings.append(Finding(
                            rule="ML03",
                            severity=Severity.CRITICAL,
                            message=(f"SQL injection: tool '{handler.name}' uses f-string "
                                     f"with user input in SQL query"),
                            file=handler.file,
                            line=node.lineno,
                            tool_name=handler.name,
                            suggestion="Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id = ?', (param,))",
                        ))
                    # .format() with params
                    elif isinstance(arg, ast.Call) and _is_format_call_with_param(arg, params):
                        findings.append(Finding(
                            rule="ML03",
                            severity=Severity.CRITICAL,
                            message=(f"SQL injection: tool '{handler.name}' uses .format() "
                                     f"with user input in SQL query"),
                            file=handler.file,
                            line=node.lineno,
                            tool_name=handler.name,
                            suggestion="Use parameterized queries instead of string formatting.",
                        ))
                    # % formatting
                    elif isinstance(arg, ast.BinOp) and _is_percent_format_with_param(arg, params):
                        findings.append(Finding(
                            rule="ML03",
                            severity=Severity.CRITICAL,
                            message=(f"SQL injection: tool '{handler.name}' uses % formatting "
                                     f"with user input in SQL query"),
                            file=handler.file,
                            line=node.lineno,
                            tool_name=handler.name,
                            suggestion="Use parameterized queries instead of string formatting.",
                        ))
                    # String concatenation with params
                    elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                        if _node_uses_param(arg, params):
                            findings.append(Finding(
                                rule="ML03",
                                severity=Severity.CRITICAL,
                                message=(f"SQL injection: tool '{handler.name}' uses string "
                                         f"concatenation with user input in SQL query"),
                                file=handler.file,
                                line=node.lineno,
                                tool_name=handler.name,
                                suggestion="Use parameterized queries instead of string concatenation.",
                            ))

        return findings

    # ── ML04: SSRF ────────────────────────────────────────────────────

    def _check_ssrf(self, handler: MCPHandler, params: set[str],
                     imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue
            call_name = _resolve_call_name(node, imports)
            if not call_name:
                continue

            is_http = False
            for hf in HTTP_FUNCS:
                if call_name == hf:
                    is_http = True
                    break

            # Also catch: session.get(), client.get(), httpx.AsyncClient.get() etc.
            # But NOT dict.get(), os.environ.get(), etc.
            if not is_http and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr in ("get", "post", "put", "delete", "head", "patch", "request", "fetch"):
                    # Exclude known non-HTTP .get() patterns
                    if call_name and any(call_name.startswith(p) for p in
                                         ("os.", "dict.", "collections.", "builtins.",
                                          "json.", "re.", "sys.", "pathlib.")):
                        pass  # Not HTTP
                    elif node.args and _node_uses_param(node.args[0], params):
                        is_http = True

            if is_http and node.args and _node_uses_param(node.args[0], params):
                findings.append(Finding(
                    rule="ML04",
                    severity=Severity.HIGH,
                    message=(f"SSRF risk: tool '{handler.name}' makes HTTP request "
                             f"with user-controlled URL"),
                    file=handler.file,
                    line=node.lineno,
                    tool_name=handler.name,
                    suggestion=("Validate URLs against an allowlist of permitted domains/schemes. "
                                "Block internal IPs (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, "
                                "192.168.0.0/16, 169.254.169.254). Use URL parsing to verify scheme is https."),
                ))

        return findings

    # ── ML05: Code Execution ──────────────────────────────────────────

    def _check_code_execution(self, handler: MCPHandler, params: set[str],
                               imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        dangerous = {"eval", "exec", "compile", "__import__"}

        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue

            call_name = _resolve_call_name(node, imports)
            if call_name in dangerous or (call_name and call_name.split(".")[-1] in dangerous):
                if node.args and _node_uses_param(node.args[0], params):
                    findings.append(Finding(
                        rule="ML05",
                        severity=Severity.CRITICAL,
                        message=(f"Code execution: tool '{handler.name}' passes user input "
                                 f"to {call_name}()"),
                        file=handler.file,
                        line=node.lineno,
                        tool_name=handler.name,
                        suggestion=("Never pass user input to eval/exec/compile. "
                                    "Use safe alternatives: ast.literal_eval() for data parsing, "
                                    "or implement a proper parser/interpreter."),
                    ))
                elif not node.args:
                    pass  # No args, skip
                else:
                    # Even without direct param, eval/exec in tool is risky
                    findings.append(Finding(
                        rule="ML05",
                        severity=Severity.MEDIUM,
                        message=(f"Code execution: tool '{handler.name}' uses {call_name}() "
                                 f"— ensure input is not user-controlled"),
                        file=handler.file,
                        line=node.lineno,
                        tool_name=handler.name,
                        suggestion="Avoid eval/exec in tool handlers. If necessary, ensure "
                                   "input is never derived from tool parameters.",
                    ))

        return findings

    # ── ML06: Unsafe Deserialization ──────────────────────────────────

    def _check_unsafe_deserialization(self, handler: MCPHandler, params: set[str],
                                      imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        deser_funcs = {
            "pickle.loads": "pickle",
            "pickle.load": "pickle",
            "pickle.Unpickler": "pickle",
            "yaml.load": "yaml (use yaml.safe_load)",
            "yaml.unsafe_load": "yaml",
            "marshal.loads": "marshal",
            "marshal.load": "marshal",
            "shelve.open": "shelve (uses pickle)",
            "jsonpickle.decode": "jsonpickle",
        }

        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue
            call_name = _resolve_call_name(node, imports)
            if not call_name:
                continue

            for func, desc in deser_funcs.items():
                if call_name == func or call_name.endswith(f".{func.split('.')[-1]}"):
                    # Check if yaml.load has Loader=SafeLoader
                    if "yaml.load" in (call_name or "") and call_name and "unsafe" not in call_name:
                        has_safe_loader = False
                        for kw in node.keywords:
                            if kw.arg == "Loader":
                                val = _get_string_value(kw.value) if isinstance(kw.value, ast.Constant) else None
                                if isinstance(kw.value, ast.Attribute) and kw.value.attr in ("SafeLoader", "CSafeLoader"):
                                    has_safe_loader = True
                                elif isinstance(kw.value, ast.Name) and kw.value.id in ("SafeLoader", "CSafeLoader"):
                                    has_safe_loader = True
                        if has_safe_loader:
                            continue

                    severity = Severity.CRITICAL if _node_uses_param(node, params) else Severity.HIGH
                    findings.append(Finding(
                        rule="ML06",
                        severity=severity,
                        message=(f"Unsafe deserialization: tool '{handler.name}' uses "
                                 f"{desc} deserialization"),
                        file=handler.file,
                        line=node.lineno,
                        tool_name=handler.name,
                        suggestion=(f"Avoid {desc} deserialization in tool handlers. "
                                    "Use JSON for data interchange. If YAML is needed, "
                                    "use yaml.safe_load()."),
                    ))
                    break

        return findings

    # ── ML07: Hardcoded Secrets ───────────────────────────────────────

    def _check_hardcoded_secrets(self, filepath: str, source: str) -> list[Finding]:
        findings: list[Finding] = []
        for i, line in enumerate(source.splitlines(), 1):
            # Skip comments
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for pattern, desc in SECRET_PATTERNS:
                if re.search(pattern, line):
                    findings.append(Finding(
                        rule="ML07",
                        severity=Severity.CRITICAL,
                        message=f"Hardcoded secret: {desc} detected",
                        file=filepath,
                        line=i,
                        suggestion="Use environment variables or a secrets manager. "
                                   "Never hardcode credentials in source code.",
                    ))
                    break  # One finding per line
        return findings

    # ── ML08: Missing Input Validation ────────────────────────────────

    def _check_missing_input_validation(self, handler: MCPHandler) -> list[Finding]:
        findings: list[Finding] = []
        if handler.kind != "tool":
            return findings

        unannotated = [p for p, has in handler.has_annotations.items() if not has]
        if unannotated:
            findings.append(Finding(
                rule="ML08",
                severity=Severity.MEDIUM,
                message=(f"Missing input validation: tool '{handler.name}' has "
                         f"untyped parameters: {', '.join(unannotated)}"),
                file=handler.file,
                line=handler.line,
                tool_name=handler.name,
                suggestion=("Add type annotations to all tool parameters. "
                            "MCP uses annotations to generate input schemas. "
                            "Untyped parameters accept any input without validation."),
            ))

        return findings

    # ── ML09: Sensitive File Access ───────────────────────────────────

    def _check_sensitive_file_access(self, handler: MCPHandler,
                                      imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        # Walk the AST for string constants referencing sensitive paths
        for node in ast.walk(handler.node):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value
                for pattern in SENSITIVE_FILES:
                    if re.search(pattern, val, re.IGNORECASE):
                        # Avoid false positives from docstrings
                        if node.lineno == handler.line + 1:
                            continue  # Likely docstring line
                        findings.append(Finding(
                            rule="ML09",
                            severity=Severity.HIGH,
                            message=(f"Sensitive file access: tool '{handler.name}' "
                                     f"references '{val}'"),
                            file=handler.file,
                            line=node.lineno,
                            tool_name=handler.name,
                            suggestion="Avoid accessing sensitive files in tool handlers. "
                                       "If necessary, use explicit allowlists and validate paths.",
                        ))
                        break

        return findings

    # ── ML10: Information Disclosure ──────────────────────────────────

    def _check_information_disclosure(self, handler: MCPHandler,
                                       imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        for node in ast.walk(handler.node):
            if isinstance(node, ast.Call):
                call_name = _resolve_call_name(node, imports)
                # traceback.format_exc(), traceback.print_exc()
                if call_name and "traceback" in call_name:
                    findings.append(Finding(
                        rule="ML10",
                        severity=Severity.MEDIUM,
                        message=(f"Information disclosure: tool '{handler.name}' "
                                 f"returns traceback information via {call_name}()"),
                        file=handler.file,
                        line=node.lineno,
                        tool_name=handler.name,
                        suggestion="Return user-friendly error messages. Avoid returning "
                                   "full stack traces which may reveal internal paths and code.",
                    ))
                # os.environ access
                if call_name and ("os.environ" in call_name or "os.getenv" in call_name):
                    findings.append(Finding(
                        rule="ML10",
                        severity=Severity.LOW,
                        message=(f"Information disclosure: tool '{handler.name}' "
                                 f"accesses environment variables"),
                        file=handler.file,
                        line=node.lineno,
                        tool_name=handler.name,
                        suggestion="Be cautious about which env vars are accessed in tool handlers. "
                                   "Never return env var values directly to the user/LLM.",
                    ))

            # Returning exception directly
            if isinstance(node, ast.Return) and node.value:
                if isinstance(node.value, ast.Call):
                    cn = _resolve_call_name(node.value, imports)
                    if cn and any(x in (cn or "") for x in ["str(e)", "repr(e)", "traceback"]):
                        findings.append(Finding(
                            rule="ML10",
                            severity=Severity.MEDIUM,
                            message=(f"Information disclosure: tool '{handler.name}' "
                                     f"may return exception details"),
                            file=handler.file,
                            line=node.lineno,
                            tool_name=handler.name,
                            suggestion="Return generic error messages instead of raw exception details.",
                        ))

            # Check for `except Exception as e: return str(e)` pattern
            if isinstance(node, ast.ExceptHandler) and node.name:
                for child in ast.walk(node):
                    if isinstance(child, ast.Return) and child.value:
                        # Check if returning str(e) or f"Error: {e}"
                        if isinstance(child.value, ast.Call):
                            if (isinstance(child.value.func, ast.Name) and
                                    child.value.func.id in ("str", "repr") and
                                    child.value.args):
                                if (isinstance(child.value.args[0], ast.Name) and
                                        child.value.args[0].id == node.name):
                                    findings.append(Finding(
                                        rule="ML10",
                                        severity=Severity.LOW,
                                        message=(f"Information disclosure: tool '{handler.name}' "
                                                 f"returns exception string to caller"),
                                        file=handler.file,
                                        line=child.lineno,
                                        tool_name=handler.name,
                                        suggestion="Return a generic error message. Exception details "
                                                   "may reveal internal implementation details.",
                                    ))
                        elif isinstance(child.value, ast.JoinedStr):
                            for val in child.value.values:
                                if (isinstance(val, ast.FormattedValue) and
                                        isinstance(val.value, ast.Name) and
                                        val.value.id == node.name):
                                    findings.append(Finding(
                                        rule="ML10",
                                        severity=Severity.LOW,
                                        message=(f"Information disclosure: tool '{handler.name}' "
                                                 f"embeds exception in return value"),
                                        file=handler.file,
                                        line=child.lineno,
                                        tool_name=handler.name,
                                        suggestion="Return a generic error message instead.",
                                    ))

        return findings

    # ── ML11: Missing Error Handling ──────────────────────────────────

    def _check_missing_error_handling(self, handler: MCPHandler) -> list[Finding]:
        findings: list[Finding] = []
        if handler.kind != "tool":
            return findings

        # Check if the function body has any try/except
        has_try = False
        has_risky_ops = False
        for node in ast.walk(handler.node):
            if isinstance(node, (ast.Try,)):
                has_try = True
            if isinstance(node, ast.Call):
                # Risky operations that should have error handling
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in ("execute", "read", "write", "get", "post",
                                           "run", "check_output", "urlopen"):
                        has_risky_ops = True
                elif isinstance(node.func, ast.Name):
                    if node.func.id in ("open", "eval", "exec"):
                        has_risky_ops = True

        if has_risky_ops and not has_try:
            findings.append(Finding(
                rule="ML11",
                severity=Severity.MEDIUM,
                message=(f"Missing error handling: tool '{handler.name}' performs "
                         f"risky operations without try/except"),
                file=handler.file,
                line=handler.line,
                tool_name=handler.name,
                suggestion=("Wrap risky operations (I/O, network, database) in try/except. "
                            "Return meaningful error messages to the LLM instead of crashing."),
            ))

        return findings

    # ── ML12: Tool Description Injection ──────────────────────────────

    def _check_description_injection(self, handler: MCPHandler) -> list[Finding]:
        findings: list[Finding] = []
        desc = handler.description
        if not desc:
            if handler.kind == "tool":
                findings.append(Finding(
                    rule="ML12",
                    severity=Severity.LOW,
                    message=(f"Missing description: tool '{handler.name}' has no docstring. "
                             f"Tool descriptions help LLMs use tools correctly."),
                    file=handler.file,
                    line=handler.line,
                    tool_name=handler.name,
                    suggestion="Add a clear docstring explaining what the tool does, "
                               "its parameters, and expected behavior.",
                ))
            return findings

        for pattern, desc_type in INJECTION_PATTERNS:
            if re.search(pattern, desc, re.IGNORECASE):
                findings.append(Finding(
                    rule="ML12",
                    severity=Severity.CRITICAL,
                    message=(f"Description injection: tool '{handler.name}' description "
                             f"contains {desc_type} pattern"),
                    file=handler.file,
                    line=handler.line,
                    tool_name=handler.name,
                    suggestion="Remove injection patterns from tool descriptions. "
                               "Descriptions should be factual and instructional, "
                               "not contain hidden instructions for the LLM.",
                ))

        # Check for excessively long descriptions (could hide instructions)
        if len(desc) > 2000:
            findings.append(Finding(
                rule="ML12",
                severity=Severity.MEDIUM,
                message=(f"Suspicious description: tool '{handler.name}' has an "
                         f"unusually long description ({len(desc)} chars)"),
                file=handler.file,
                line=handler.line,
                tool_name=handler.name,
                suggestion="Keep tool descriptions concise. Excessively long descriptions "
                           "may hide injection payloads.",
            ))

        return findings

    # ── ML13: Excessive Permissions (shell=True) ──────────────────────

    def _check_shell_true(self, handler: MCPHandler,
                           imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue
            call_name = _resolve_call_name(node, imports)
            if not call_name:
                continue

            if "subprocess" in call_name and _has_shell_true(node):
                # Already caught by ML01 if params are used, but flag shell=True regardless
                if not any(_node_uses_param(arg, set(handler.params)) for arg in node.args):
                    findings.append(Finding(
                        rule="ML13",
                        severity=Severity.MEDIUM,
                        message=(f"Excessive permissions: tool '{handler.name}' uses "
                                 f"subprocess with shell=True"),
                        file=handler.file,
                        line=node.lineno,
                        tool_name=handler.name,
                        suggestion="Avoid shell=True in subprocess calls. Use a list of "
                                   "arguments instead. Shell execution enables command chaining.",
                    ))

            # Check for sudo
            if node.args:
                for arg in node.args:
                    sv = _get_string_value(arg)
                    if sv and ("sudo " in sv or sv.startswith("sudo")):
                        findings.append(Finding(
                            rule="ML13",
                            severity=Severity.CRITICAL,
                            message=(f"Excessive permissions: tool '{handler.name}' "
                                     f"executes commands with sudo"),
                            file=handler.file,
                            line=node.lineno,
                            tool_name=handler.name,
                            suggestion="MCP tools should not require elevated privileges. "
                                       "Run with least-privilege principle.",
                        ))

        return findings

    # ── ML14: Missing Timeout ─────────────────────────────────────────

    def _check_missing_timeout(self, handler: MCPHandler,
                                imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue
            call_name = _resolve_call_name(node, imports)
            if not call_name:
                continue

            # HTTP calls without timeout
            is_http = False
            for hf in HTTP_FUNCS:
                if call_name == hf:
                    is_http = True
                    break

            # Catch session.get/post etc but NOT os.environ.get, dict.get
            if not is_http and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr in ("get", "post", "put", "delete", "head", "patch", "request", "fetch"):
                    if call_name and any(call_name.startswith(p) for p in
                                         ("os.", "dict.", "collections.", "builtins.",
                                          "json.", "re.", "sys.", "pathlib.")):
                        pass
                    else:
                        is_http = True

            if is_http and not _has_timeout(node):
                findings.append(Finding(
                    rule="ML14",
                    severity=Severity.MEDIUM,
                    message=(f"Missing timeout: tool '{handler.name}' makes HTTP request "
                             f"via {call_name}() without timeout"),
                    file=handler.file,
                    line=node.lineno,
                    tool_name=handler.name,
                    suggestion="Always set timeout= on HTTP requests to prevent "
                               "tool handlers from hanging indefinitely.",
                ))

            # subprocess without timeout
            if call_name and "subprocess" in call_name:
                if call_name.endswith((".run", ".call", ".check_call", ".check_output")):
                    if not _has_timeout(node):
                        findings.append(Finding(
                            rule="ML14",
                            severity=Severity.MEDIUM,
                            message=(f"Missing timeout: tool '{handler.name}' calls "
                                     f"{call_name}() without timeout"),
                            file=handler.file,
                            line=node.lineno,
                            tool_name=handler.name,
                            suggestion="Set timeout= on subprocess calls to prevent "
                                       "tool handlers from hanging.",
                        ))

        return findings

    # ── ML15: Resource Leaks ──────────────────────────────────────────

    def _check_resource_leaks(self, handler: MCPHandler,
                               imports: ImportTracker) -> list[Finding]:
        findings: list[Finding] = []
        for node in ast.walk(handler.node):
            if not isinstance(node, ast.Call):
                continue
            call_name = _resolve_call_name(node, imports)

            # open() not in a with statement
            if call_name in ("open", "builtins.open", "io.open"):
                # Check if parent is a With statement
                if not self._is_in_with(node, handler.node):
                    # Check if result is assigned and closed
                    findings.append(Finding(
                        rule="ML15",
                        severity=Severity.LOW,
                        message=(f"Resource leak: tool '{handler.name}' opens a file "
                                 f"without a context manager (with statement)"),
                        file=handler.file,
                        line=node.lineno,
                        tool_name=handler.name,
                        suggestion="Use 'with open(...) as f:' to ensure files are properly closed.",
                    ))

        return findings

    def _is_in_with(self, target: ast.AST, root: ast.AST) -> bool:
        """Check if a node is inside a 'with' statement's context expression."""
        for node in ast.walk(root):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if isinstance(item.context_expr, ast.Call):
                        # Check if it's the same call (by line number)
                        if item.context_expr.lineno == target.lineno:
                            return True
        return False


# ── Scoring ───────────────────────────────────────────────────────────

def calculate_score(findings: list[Finding]) -> int:
    """Calculate a 0-100 safety score."""
    score = 100
    for f in findings:
        if f.severity == Severity.CRITICAL:
            score -= 15
        elif f.severity == Severity.HIGH:
            score -= 10
        elif f.severity == Severity.MEDIUM:
            score -= 5
        elif f.severity == Severity.LOW:
            score -= 2
        elif f.severity == Severity.INFO:
            score -= 1
    return max(0, score)


def score_to_grade(score: int) -> str:
    """Convert score to letter grade."""
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


# ── CLI ───────────────────────────────────────────────────────────────

def find_python_files(paths: list[str]) -> list[str]:
    """Find all Python files in the given paths."""
    files: list[str] = []
    for path in paths:
        p = Path(path)
        if p.is_file() and p.suffix == ".py":
            files.append(str(p))
        elif p.is_dir():
            for f in sorted(p.rglob("*.py")):
                # Skip common non-source dirs
                parts = f.parts
                if any(skip in parts for skip in
                       ("__pycache__", ".git", ".venv", "venv",
                        "node_modules", ".tox", ".eggs", "*.egg-info")):
                    continue
                files.append(str(f))
    return files


def print_findings(findings: list[Finding], *, verbose: bool = False,
                   no_color: bool = False) -> None:
    """Print findings to stderr in human-readable format."""
    if not findings:
        return

    current_file = ""
    for f in sorted(findings, key=lambda x: (x.file, x.line)):
        if f.file != current_file:
            current_file = f.file
            print(f"\n{'─' * 60}", file=sys.stderr)
            print(f"  {current_file}", file=sys.stderr)
            print(f"{'─' * 60}", file=sys.stderr)

        sev = f.severity
        prefix = f"{sev.emoji()} {sev.label():8s}" if not no_color else f"[{sev.label():8s}]"
        tool_info = f" (tool: {f.tool_name})" if f.tool_name else ""
        print(f"  {prefix} {f.rule} L{f.line}: {f.message}{tool_info}", file=sys.stderr)
        if verbose and f.suggestion:
            print(f"           💡 {f.suggestion}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="mcplint",
        description="MCP Server Source Code Security Linter — "
                    "static analysis for MCP tool/resource/prompt handlers",
    )
    parser.add_argument("paths", nargs="*", default=["."],
                        help="Files or directories to scan (default: current directory)")
    parser.add_argument("--check", action="store_true",
                        help="CI mode: exit 1 if any findings above threshold")
    parser.add_argument("--json", action="store_true", dest="json_output",
                        help="Output findings as JSON")
    parser.add_argument("--severity", choices=["info", "low", "medium", "high", "critical"],
                        default="info", help="Minimum severity to report (default: info)")
    parser.add_argument("--ignore", metavar="RULES", default="",
                        help="Comma-separated rules to ignore (e.g., ML07,ML15)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show fix suggestions")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable emoji/color output")
    parser.add_argument("--version", action="version", version=f"mcplint {__version__}")

    args = parser.parse_args(argv)

    severity_map = {
        "info": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }
    severity_filter = severity_map[args.severity]
    ignore_rules = set(r.strip().upper() for r in args.ignore.split(",") if r.strip())

    linter = MCPLinter(
        severity_filter=severity_filter,
        ignore_rules=ignore_rules,
        verbose=args.verbose,
    )

    # Handle stdin
    if args.paths == ["-"] or (len(args.paths) == 1 and args.paths[0] == "-"):
        source = sys.stdin.read()
        all_findings = linter.lint_file("<stdin>", source)
    else:
        files = find_python_files(args.paths)
        if not files:
            print("mcplint: no Python files found", file=sys.stderr)
            return 0

        all_findings: list[Finding] = []
        for filepath in files:
            all_findings.extend(linter.lint_file(filepath))

    if not all_findings:
        score = 100
        grade = "A+"
        if not args.json_output:
            print(f"\n✅ No issues found — {grade} ({score}/100)", file=sys.stderr)
        else:
            print(json.dumps({"findings": [], "score": score, "grade": grade,
                               "total": 0}, indent=2))
        return 0

    score = calculate_score(all_findings)
    grade = score_to_grade(score)

    if args.json_output:
        output = {
            "findings": [f.to_dict() for f in all_findings],
            "score": score,
            "grade": grade,
            "total": len(all_findings),
            "by_severity": {},
        }
        for sev in Severity:
            count = sum(1 for f in all_findings if f.severity == sev)
            if count:
                output["by_severity"][sev.label()] = count
        print(json.dumps(output, indent=2))
    else:
        print_findings(all_findings, verbose=args.verbose, no_color=args.no_color)

        # Summary
        crit = sum(1 for f in all_findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in all_findings if f.severity == Severity.HIGH)
        med = sum(1 for f in all_findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in all_findings if f.severity == Severity.LOW)
        info = sum(1 for f in all_findings if f.severity == Severity.INFO)

        print(f"\n{'═' * 60}", file=sys.stderr)
        print(f"  mcplint — {grade} ({score}/100)", file=sys.stderr)
        print(f"  {len(all_findings)} finding(s): ", end="", file=sys.stderr)
        parts = []
        if crit:
            parts.append(f"🔴 {crit} critical")
        if high:
            parts.append(f"🟠 {high} high")
        if med:
            parts.append(f"🟡 {med} medium")
        if low:
            parts.append(f"🔵 {low} low")
        if info:
            parts.append(f"ℹ️ {info} info")
        print(", ".join(parts), file=sys.stderr)
        print(f"{'═' * 60}", file=sys.stderr)

    if args.check and all_findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
