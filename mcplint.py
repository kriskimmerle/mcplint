#!/usr/bin/env python3
"""mcplint - MCP Configuration Security Linter

Static security analysis for Model Context Protocol (MCP) configuration files.
Checks claude_desktop_config.json, cursor mcp.json, VS Code mcp.json, and
other MCP config formats for security issues, misconfigurations, and best
practice violations.

Zero dependencies. Stdlib only. Single file.

Usage:
    mcplint config.json                   # Lint a config file
    mcplint --auto                        # Auto-detect config files
    mcplint --format json config.json     # JSON output
    mcplint --check config.json           # CI mode (exit 1 on errors)
    mcplint --list-rules                  # Show all rules
    mcplint --fix config.json             # Show fix suggestions
"""

__version__ = "1.0.0"

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ── Severity ──────────────────────────────────────────────────────────────────

class Severity(Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    def symbol(self) -> str:
        return {"error": "🔴", "warning": "🟡", "info": "ℹ️ "}[self.value]

    def label(self) -> str:
        return self.value.upper()


# ── Finding ───────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule_id: str
    severity: Severity
    server: str
    message: str
    detail: str = ""
    recommendation: str = ""
    matched: str = ""


# ── Rules ─────────────────────────────────────────────────────────────────────

RULES = {
    # Critical Security
    "ML001": ("Shell Injection Risk", Severity.ERROR,
              "Command uses a shell interpreter or args contain shell metacharacters"),
    "ML002": ("Dangerous Command", Severity.ERROR,
              "Command or args contain destructive or risky operations"),
    "ML003": ("Hardcoded Secret", Severity.ERROR,
              "Environment variable contains what appears to be a hardcoded secret"),
    "ML004": ("Overly Broad Filesystem Access", Severity.ERROR,
              "Server has access to root or home directory trees"),
    "ML005": ("Unvetted Auto-Install", Severity.ERROR,
              "Package manager runs with auto-install/auto-yes without pinned versions"),
    "ML006": ("Secret in Arguments", Severity.ERROR,
              "Command arguments contain what appears to be a secret or API key"),

    # Warnings
    "ML007": ("Relative/Bare Command", Severity.WARNING,
              "Command is not an absolute path — vulnerable to PATH hijacking"),
    "ML008": ("Unpinned Package Version", Severity.WARNING,
              "Package installed without version pinning — supply chain risk"),
    "ML009": ("Debug Mode Enabled", Severity.WARNING,
              "Debug/verbose flags in production config may leak sensitive info"),
    "ML010": ("Excessive Server Count", Severity.WARNING,
              "Large number of MCP servers increases attack surface"),
    "ML011": ("HTTP Server Without Auth", Severity.WARNING,
              "HTTP/SSE MCP server configured without authentication headers"),
    "ML012": ("Writable Sensitive Paths", Severity.WARNING,
              "Server has access to paths containing sensitive data"),
    "ML013": ("Deprecated/Abandoned Package", Severity.WARNING,
              "Server uses a package with known issues or abandonment"),

    # Info
    "ML014": ("Network-Capable Server", Severity.INFO,
              "Server likely makes outbound network connections"),
    "ML015": ("Node.js Supply Chain Surface", Severity.INFO,
              "Server uses Node.js/npx — larger supply chain attack surface"),
    "ML016": ("Docker Execution", Severity.INFO,
              "Server runs inside Docker container — check volume mounts"),
    "ML017": ("Empty Server Configuration", Severity.INFO,
              "Server has no arguments or minimal configuration"),
}


# ── Known problematic/vulnerable MCP packages ────────────────────────────────

# Packages known to have had security issues or are abandoned.
# Format: package_name -> (reason, severity)
KNOWN_PROBLEMATIC = {
    # Placeholder list — update as real vulnerabilities are disclosed
    # "example-mcp-server": ("Known RCE vulnerability CVE-2026-XXXX", Severity.ERROR),
}

# ── Secret patterns ──────────────────────────────────────────────────────────

SECRET_PATTERNS = [
    (r'sk-[a-zA-Z0-9]{20,}', "OpenAI API key"),
    (r'sk-proj-[a-zA-Z0-9_-]{20,}', "OpenAI project key"),
    (r'sk-ant-[a-zA-Z0-9_-]{20,}', "Anthropic API key"),
    (r'ghp_[a-zA-Z0-9]{36}', "GitHub personal access token"),
    (r'gho_[a-zA-Z0-9]{36}', "GitHub OAuth token"),
    (r'github_pat_[a-zA-Z0-9_]{22,}', "GitHub fine-grained token"),
    (r'glpat-[a-zA-Z0-9_-]{20,}', "GitLab personal access token"),
    (r'AKIA[0-9A-Z]{16}', "AWS access key"),
    (r'xoxb-[a-zA-Z0-9-]+', "Slack bot token"),
    (r'xoxp-[a-zA-Z0-9-]+', "Slack user token"),
    (r'xapp-[a-zA-Z0-9-]+', "Slack app token"),
    (r'sk_live_[a-zA-Z0-9]{20,}', "Stripe live key"),
    (r'sk_test_[a-zA-Z0-9]{20,}', "Stripe test key"),
    (r'rk_live_[a-zA-Z0-9]{20,}', "Stripe restricted key"),
    (r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}', "SendGrid API key"),
    (r'key-[a-zA-Z0-9]{32}', "Mailgun API key"),
    (r'[a-f0-9]{32}-us[0-9]{1,2}', "Mailchimp API key"),
    (r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----', "Private key"),
    (r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}', "JWT token"),
    (r'mongodb(\+srv)?://[^/\s]{10,}', "MongoDB connection string"),
    (r'postgres(ql)?://[^/\s]{10,}', "PostgreSQL connection string"),
    (r'mysql://[^/\s]{10,}', "MySQL connection string"),
    (r'redis://[^/\s]{10,}', "Redis connection string"),
]

# Env var names that typically contain secrets
SECRET_ENV_NAMES = [
    r'.*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?).*',
    r'.*(?:AUTH|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CLIENT[_-]?SECRET).*',
    r'.*(?:DATABASE[_-]?URL|DB[_-]?PASSWORD|ENCRYPTION[_-]?KEY).*',
    r'.*(?:WEBHOOK[_-]?SECRET|SIGNING[_-]?KEY|JWT[_-]?SECRET).*',
]

# Values that are clearly not real secrets (placeholders, defaults)
PLACEHOLDER_VALUES = {
    "", "your-api-key-here", "your-api-key", "your_api_key",
    "changeme", "CHANGEME", "change-me", "replace-me",
    "your-token-here", "your-secret-here", "xxx", "XXX",
    "todo", "TODO", "fixme", "FIXME", "test", "TEST",
    "example", "placeholder", "dummy", "default",
    "sk-xxxx", "sk-your-key-here", "INSERT_KEY_HERE",
    "your-key", "api-key", "secret-key",
}

# ── Dangerous patterns ────────────────────────────────────────────────────────

SHELL_INTERPRETERS = {"sh", "bash", "zsh", "fish", "csh", "tcsh", "ksh",
                       "dash", "ash", "powershell", "pwsh", "cmd", "cmd.exe"}

SHELL_METACHARACTERS = re.compile(r'[|;&`$]|\$\(|`.*`|>\s*/')

DANGEROUS_COMMANDS = [
    (r'\brm\s+(-[a-zA-Z]*)?.*/', "rm with path — destructive operation"),
    (r'curl\s+.*\|\s*(sh|bash)', "curl piped to shell — code execution"),
    (r'wget\s+.*\|\s*(sh|bash)', "wget piped to shell — code execution"),
    (r'\beval\b', "eval — arbitrary code execution"),
    (r'\bexec\b', "exec — arbitrary code execution"),
    (r'chmod\s+777', "chmod 777 — world-writable permissions"),
    (r'chmod\s+\+s', "setuid bit — privilege escalation"),
    (r'\bsudo\b', "sudo — privilege escalation"),
    (r'\bsu\s', "su — user switching"),
    (r'dd\s+.*of=/dev/', "dd to device — destructive operation"),
    (r'mkfs', "mkfs — filesystem creation"),
    (r':(){ :\|:& };:', "fork bomb"),
    (r'>\s*/dev/sd', "write to block device"),
    (r'python\s+-c\s+["\'].*import\s+os', "python -c with os module"),
    (r'node\s+-e\s+["\'].*require.*child_process', "node -e with child_process"),
]

# Sensitive filesystem paths
SENSITIVE_PATHS = [
    (r'^/$', "root filesystem"),
    (r'^/etc\b', "/etc — system configuration"),
    (r'^/root\b', "/root — root home directory"),
    (r'^/var/log\b', "/var/log — system logs"),
    (r'^/proc\b', "/proc — process information"),
    (r'^/sys\b', "/sys — kernel parameters"),
    (r'^~$', "entire home directory"),
    (r'(?:^|/)\.ssh\b', ".ssh directory — SSH keys"),
    (r'(?:^|/)\.gnupg\b', ".gnupg directory — GPG keys"),
    (r'(?:^|/)\.aws\b', ".aws directory — AWS credentials"),
    (r'(?:^|/)\.kube\b', ".kube directory — Kubernetes config"),
    (r'(?:^|/)\.docker\b', ".docker directory — Docker config"),
    (r'(?:^|/)\.env\b', ".env file — secrets"),
    (r'(?:^|/)\.git-credentials\b', ".git-credentials — Git tokens"),
    (r'(?:^|/)\.netrc\b', ".netrc — network credentials"),
    (r'(?:^|/)\.npmrc\b', ".npmrc — npm tokens"),
    (r'(?:^|/)\.pypirc\b', ".pypirc — PyPI tokens"),
    (r'(?:^|/)\.cursor\b', ".cursor directory — Cursor config/MCP"),
    (r'(?:^|/)\.claude\b', ".claude directory — Claude config"),
]

BROAD_PATHS = [
    (r'^/$', "root filesystem (/)"),
    (r'^/home$', "/home — all users"),
    (r'^/Users$', "/Users — all users"),
    (r'^~$', "home directory (~)"),
    (r'^C:\\\\?$', "C: drive root"),
    (r'^/tmp$', "/tmp — world-writable"),
    (r'^/var$', "/var — system data"),
]

# Network-related keywords
NETWORK_KEYWORDS = {"http", "https", "api", "fetch", "request", "webhook",
                    "slack", "discord", "email", "smtp", "send", "post",
                    "github", "gitlab", "jira", "notion", "google",
                    "database", "db", "sql", "mongo", "redis", "postgres",
                    "s3", "aws", "gcp", "azure", "cloud"}


# ── Config Parsing ────────────────────────────────────────────────────────────

def parse_config(filepath: str) -> Tuple[Dict[str, Any], str]:
    """Parse an MCP config file and return (servers_dict, config_type).

    Handles multiple formats:
    - Claude Desktop: {"mcpServers": {...}}
    - Cursor: {"mcpServers": {...}}
    - VS Code: {"servers": {...}} or {"mcpServers": {...}} or {"mcp": {"servers": {...}}}
    - Plain: {"server-name": {"command": ...}}
    """
    path = Path(filepath)
    if not path.exists():
        print(f"Error: File not found: {filepath}", file=sys.stderr)
        sys.exit(1)

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in {filepath}: {e}", file=sys.stderr)
        sys.exit(1)

    if not isinstance(data, dict):
        print(f"Error: Expected JSON object in {filepath}", file=sys.stderr)
        sys.exit(1)

    # Detect format
    config_type = "unknown"

    if "mcpServers" in data:
        servers = data["mcpServers"]
        # Detect specific client
        filename = path.name.lower()
        if "claude" in filename:
            config_type = "claude-desktop"
        elif "cursor" in str(path).lower() or ".cursor" in str(path):
            config_type = "cursor"
        else:
            config_type = "mcp-standard"
    elif "mcp" in data and isinstance(data["mcp"], dict):
        if "servers" in data["mcp"]:
            servers = data["mcp"]["servers"]
            config_type = "vscode"
        elif "mcpServers" in data["mcp"]:
            servers = data["mcp"]["mcpServers"]
            config_type = "vscode"
        else:
            servers = data["mcp"]
            config_type = "vscode"
    elif "servers" in data:
        servers = data["servers"]
        config_type = "generic"
    else:
        # Try to detect if it's a flat server config
        has_server_keys = any(
            isinstance(v, dict) and ("command" in v or "url" in v or "type" in v)
            for v in data.values()
        )
        if has_server_keys:
            servers = data
            config_type = "flat"
        else:
            print(f"Error: Could not detect MCP server configuration in {filepath}",
                  file=sys.stderr)
            print("Expected 'mcpServers', 'servers', or 'mcp.servers' key",
                  file=sys.stderr)
            sys.exit(1)

    if not isinstance(servers, dict):
        print(f"Error: Servers config must be an object, got {type(servers).__name__}",
              file=sys.stderr)
        sys.exit(1)

    return servers, config_type


# ── Checkers ──────────────────────────────────────────────────────────────────

def check_shell_injection(name: str, server: dict) -> List[Finding]:
    """ML001: Check for shell interpreters and metacharacters."""
    findings = []
    command = server.get("command", "")
    args = server.get("args", [])
    cmd_base = os.path.basename(command) if command else ""

    # Shell interpreter as command
    if cmd_base in SHELL_INTERPRETERS:
        findings.append(Finding(
            rule_id="ML001",
            severity=Severity.ERROR,
            server=name,
            message=f"Command uses shell interpreter: {cmd_base}",
            detail="Shell interpreters allow arbitrary command execution via args",
            recommendation=f"Run the target program directly instead of via {cmd_base}",
            matched=command,
        ))

    # Shell metacharacters in args
    args_str = " ".join(str(a) for a in args)
    if SHELL_METACHARACTERS.search(args_str):
        findings.append(Finding(
            rule_id="ML001",
            severity=Severity.ERROR,
            server=name,
            message="Arguments contain shell metacharacters",
            detail=f"Found shell operators in args: {args_str[:100]}",
            recommendation="Avoid shell operators in arguments. Use separate args instead of pipes/chains.",
            matched=args_str[:200],
        ))

    # -c flag with shell (sh -c "...")
    if cmd_base in SHELL_INTERPRETERS and "-c" in args:
        findings.append(Finding(
            rule_id="ML001",
            severity=Severity.ERROR,
            server=name,
            message=f"{cmd_base} -c executes arbitrary shell commands",
            detail="Shell -c flag runs an inline command string",
            recommendation="Run the command directly without shell wrapping",
            matched=f"{command} {args_str[:100]}",
        ))

    return findings


def check_dangerous_commands(name: str, server: dict) -> List[Finding]:
    """ML002: Check for dangerous/destructive commands."""
    findings = []
    command = server.get("command", "")
    args = server.get("args", [])
    full_cmd = f"{command} {' '.join(str(a) for a in args)}"

    for pattern, description in DANGEROUS_COMMANDS:
        if re.search(pattern, full_cmd, re.IGNORECASE):
            findings.append(Finding(
                rule_id="ML002",
                severity=Severity.ERROR,
                server=name,
                message=f"Dangerous command detected: {description}",
                detail=f"Pattern matched in: {full_cmd[:200]}",
                recommendation="Remove or replace dangerous commands with safer alternatives",
                matched=full_cmd[:200],
            ))

    return findings


def check_hardcoded_secrets(name: str, server: dict) -> List[Finding]:
    """ML003: Check for hardcoded secrets in env vars."""
    findings = []
    env = server.get("env", {})

    if not isinstance(env, dict):
        return findings

    for env_name, env_value in env.items():
        if not isinstance(env_value, str):
            continue

        # Skip empty/placeholder values
        if env_value.lower().strip() in PLACEHOLDER_VALUES or not env_value.strip():
            # Placeholders are still bad but caught differently
            continue

        # Check if the value looks like a known secret pattern
        for pattern, secret_type in SECRET_PATTERNS:
            if re.search(pattern, env_value):
                findings.append(Finding(
                    rule_id="ML003",
                    severity=Severity.ERROR,
                    server=name,
                    message=f"Hardcoded {secret_type} in env var {env_name}",
                    detail=f"Value matches {secret_type} pattern",
                    recommendation=f"Use environment variable reference instead: "
                                   f"export {env_name}=... in your shell profile",
                    matched=f"{env_name}={env_value[:8]}{'*' * max(0, len(env_value) - 8)}",
                ))
                break

        # Check if env var name suggests it's a secret but value looks hardcoded
        for name_pattern in SECRET_ENV_NAMES:
            if re.match(name_pattern, env_name, re.IGNORECASE):
                # Value is long enough to be a real secret (not "true"/"false")
                if len(env_value) >= 16 and not env_value.startswith("$"):
                    # Don't duplicate if already caught by pattern above
                    already_found = any(f.matched.startswith(f"{env_name}=")
                                        for f in findings)
                    if not already_found:
                        findings.append(Finding(
                            rule_id="ML003",
                            severity=Severity.ERROR,
                            server=name,
                            message=f"Possible hardcoded secret in {env_name}",
                            detail=f"Env var name suggests a secret, value is {len(env_value)} chars",
                            recommendation=f"Set {env_name} via shell environment, not in config file",
                            matched=f"{env_name}={env_value[:8]}{'*' * max(0, len(env_value) - 8)}",
                        ))
                break

    return findings


def check_filesystem_access(name: str, server: dict) -> List[Finding]:
    """ML004: Check for overly broad filesystem access."""
    findings = []
    args = server.get("args", [])

    for arg in args:
        arg_str = str(arg)
        # Expand ~ for checking
        expanded = os.path.expanduser(arg_str) if arg_str.startswith("~") else arg_str

        # Check for broad root-level paths
        for pattern, description in BROAD_PATHS:
            if re.match(pattern, arg_str):
                findings.append(Finding(
                    rule_id="ML004",
                    severity=Severity.ERROR,
                    server=name,
                    message=f"Overly broad filesystem access: {description}",
                    detail=f"Argument '{arg_str}' grants access to entire {description}",
                    recommendation="Restrict access to specific project directories",
                    matched=arg_str,
                ))

        # Check for sensitive paths
        for pattern, description in SENSITIVE_PATHS:
            if re.search(pattern, arg_str):
                findings.append(Finding(
                    rule_id="ML012",
                    severity=Severity.WARNING,
                    server=name,
                    message=f"Access to sensitive path: {description}",
                    detail=f"Argument '{arg_str}' may expose {description}",
                    recommendation=f"Consider whether {description} access is necessary",
                    matched=arg_str,
                ))

    return findings


def check_auto_install(name: str, server: dict) -> List[Finding]:
    """ML005: Check for unvetted auto-install commands."""
    findings = []
    command = server.get("command", "")
    args = server.get("args", [])
    cmd_base = os.path.basename(command) if command else ""
    args_str = " ".join(str(a) for a in args)
    full_cmd = f"{command} {args_str}"

    # npx -y (auto-install)
    if cmd_base == "npx" and ("-y" in args or "--yes" in args):
        # Check if using a well-known package (official MCP servers)
        well_known_scopes = {"@modelcontextprotocol/", "@anthropic/", "@google/",
                             "@microsoft/", "@openai/"}
        pkg_name = ""
        for a in args:
            a_str = str(a)
            if not a_str.startswith("-") and a_str != "npx":
                pkg_name = a_str
                break
        is_well_known = any(pkg_name.startswith(scope) for scope in well_known_scopes)

        if is_well_known:
            findings.append(Finding(
                rule_id="ML005",
                severity=Severity.WARNING,
                server=name,
                message="npx -y auto-installs packages without confirmation",
                detail=f"Package '{pkg_name}' is from a known publisher but "
                       f"-y skips confirmation",
                recommendation="Pre-install: npm install -g <package>, then use the "
                               "installed binary directly",
                matched=full_cmd[:200],
            ))
        else:
            findings.append(Finding(
                rule_id="ML005",
                severity=Severity.ERROR,
                server=name,
                message="npx -y auto-installs unvetted package without confirmation",
                detail=f"Package '{pkg_name}' is not from a known MCP publisher. "
                       f"The -y flag skips install prompts, executing unvetted code",
                recommendation="Verify the package author, install explicitly: "
                               "npm install <package>, then use npx without -y",
                matched=full_cmd[:200],
            ))
    elif cmd_base == "npx":
        # npx without -y still downloads on first use
        findings.append(Finding(
            rule_id="ML008",
            severity=Severity.WARNING,
            server=name,
            message="npx may auto-download packages on first use",
            detail="npx downloads and executes packages from npm registry",
            recommendation="Pre-install packages and use a local path instead",
            matched=full_cmd[:200],
        ))

    # pip install in command
    if re.search(r'pip\s+install', full_cmd):
        findings.append(Finding(
            rule_id="ML005",
            severity=Severity.ERROR,
            server=name,
            message="pip install in MCP server command",
            detail="Installing packages at runtime is a supply chain risk",
            recommendation="Pre-install packages in a virtual environment",
            matched=full_cmd[:200],
        ))

    # uvx / uv run --with (similar to npx)
    if cmd_base == "uvx" or (cmd_base == "uv" and "run" in args and "--with" in args):
        # This is common and somewhat expected, but worth noting version pinning
        pass  # Handled by version pinning check

    return findings


def check_secrets_in_args(name: str, server: dict) -> List[Finding]:
    """ML006: Check for secrets leaked in command arguments."""
    findings = []
    args = server.get("args", [])

    for i, arg in enumerate(args):
        arg_str = str(arg)
        for pattern, secret_type in SECRET_PATTERNS:
            if re.search(pattern, arg_str):
                findings.append(Finding(
                    rule_id="ML006",
                    severity=Severity.ERROR,
                    server=name,
                    message=f"{secret_type} found in command arguments",
                    detail=f"Secret in args[{i}]",
                    recommendation="Pass secrets via environment variables, not command args",
                    matched=f"args[{i}]={arg_str[:8]}{'*' * max(0, len(arg_str) - 8)}",
                ))
                break

        # Check for --api-key=VALUE, --token=VALUE patterns
        if re.match(r'--(api[_-]?key|token|secret|password|auth)=.{8,}',
                     arg_str, re.IGNORECASE):
            already_found = any(f.rule_id == "ML006" and f"args[{i}]" in f.matched
                                for f in findings)
            if not already_found:
                findings.append(Finding(
                    rule_id="ML006",
                    severity=Severity.ERROR,
                    server=name,
                    message=f"Secret passed via command-line flag: {arg_str.split('=')[0]}",
                    detail="Command-line arguments are visible in process listings",
                    recommendation="Pass secrets via environment variables instead",
                    matched=f"args[{i}]={arg_str[:20]}...",
                ))

    return findings


def check_relative_command(name: str, server: dict) -> List[Finding]:
    """ML007: Check for relative/bare commands."""
    findings = []
    command = server.get("command", "")

    if not command:
        return findings

    # Known package managers are OK as bare commands
    known_commands = {"npx", "node", "python", "python3", "uv", "uvx",
                      "docker", "deno", "bun", "pip", "pip3",
                      "pipx", "pdm", "poetry"}
    cmd_base = os.path.basename(command)

    if cmd_base not in known_commands and not os.path.isabs(command):
        findings.append(Finding(
            rule_id="ML007",
            severity=Severity.WARNING,
            server=name,
            message=f"Command is not an absolute path: {command}",
            detail="Relative commands are resolved via PATH, which can be hijacked",
            recommendation=f"Use absolute path: $(which {command}) or verify PATH is trusted",
            matched=command,
        ))

    return findings


def check_version_pinning(name: str, server: dict) -> List[Finding]:
    """ML008: Check for unpinned package versions."""
    findings = []
    command = server.get("command", "")
    args = server.get("args", [])
    cmd_base = os.path.basename(command) if command else ""

    # Find package names in args
    if cmd_base in ("npx", "node"):
        # Look for unpinned npm packages
        for i, arg in enumerate(args):
            arg_str = str(arg)
            if arg_str.startswith("-"):
                continue
            # Skip if it's a flag value
            if i > 0 and str(args[i - 1]) in ("-y", "--yes"):
                continue
            # Check if it looks like a package name without version
            if (re.match(r'^@?[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)?$', arg_str)
                    and not arg_str.startswith("-")
                    and "@" not in arg_str[1:]):  # @scope/ prefix vs @version
                # This might be a package name without version
                if arg_str not in ("run", "exec", "start", "test", "build"):
                    findings.append(Finding(
                        rule_id="ML008",
                        severity=Severity.WARNING,
                        server=name,
                        message=f"npm package '{arg_str}' not version-pinned",
                        detail="Without version pinning, you may get different code on each run",
                        recommendation=f"Pin version: {arg_str}@1.2.3",
                        matched=arg_str,
                    ))
                    break  # Only flag once per server

    if cmd_base in ("uv", "uvx"):
        # Check --with args for version pinning
        with_next = False
        for arg in args:
            arg_str = str(arg)
            if arg_str == "--with":
                with_next = True
                continue
            if with_next:
                with_next = False
                # Check if version is pinned
                if (re.match(r'^[a-zA-Z0-9_-]+$', arg_str)
                        and not any(c in arg_str for c in ">=<~!")):
                    findings.append(Finding(
                        rule_id="ML008",
                        severity=Severity.WARNING,
                        server=name,
                        message=f"Python package '{arg_str}' not version-pinned",
                        detail="Without version pinning, you may get different code on each run",
                        recommendation=f"Pin version: {arg_str}==1.2.3",
                        matched=arg_str,
                    ))

    return findings


def check_debug_mode(name: str, server: dict) -> List[Finding]:
    """ML009: Check for debug/verbose flags."""
    findings = []
    args = server.get("args", [])
    env = server.get("env", {})

    debug_flags = {"--debug", "--verbose", "--trace", "--dev"}
    # -v and -d only count as debug in non-docker contexts
    cmd_base = os.path.basename(server.get("command", ""))
    if cmd_base not in ("docker", "git", "tar", "cp", "mv", "rm", "rsync"):
        debug_flags.update({"-d", "-v"})
    for arg in args:
        if str(arg).lower() in debug_flags:
            findings.append(Finding(
                rule_id="ML009",
                severity=Severity.WARNING,
                server=name,
                message=f"Debug flag in config: {arg}",
                detail="Debug mode may expose sensitive information in logs",
                recommendation="Remove debug flags for production configurations",
                matched=str(arg),
            ))

    if isinstance(env, dict):
        for env_name, env_value in env.items():
            if (env_name.upper() in ("DEBUG", "VERBOSE", "TRACE", "LOG_LEVEL")
                    and str(env_value).lower() in ("true", "1", "yes", "debug", "trace")):
                findings.append(Finding(
                    rule_id="ML009",
                    severity=Severity.WARNING,
                    server=name,
                    message=f"Debug environment variable: {env_name}={env_value}",
                    detail="Debug mode may expose sensitive information",
                    recommendation=f"Set {env_name}=false or remove for production",
                    matched=f"{env_name}={env_value}",
                ))

    return findings


def check_http_auth(name: str, server: dict) -> List[Finding]:
    """ML011: Check HTTP/SSE servers for authentication."""
    findings = []
    url = server.get("url", "")
    server_type = server.get("type", "")
    headers = server.get("headers", {})

    if not url and server_type not in ("http", "sse", "streamable-http"):
        return findings

    if url or server_type in ("http", "sse", "streamable-http"):
        # Check if there are auth headers
        has_auth = False
        if isinstance(headers, dict):
            for header_name in headers:
                if header_name.lower() in ("authorization", "x-api-key",
                                            "x-auth-token", "cookie"):
                    has_auth = True
                    break

        if not has_auth and url:
            # Check if URL has credentials
            if "@" in url and "://" in url:
                has_auth = True  # Basic auth in URL (still bad, but different issue)

            if not has_auth:
                findings.append(Finding(
                    rule_id="ML011",
                    severity=Severity.WARNING,
                    server=name,
                    message="HTTP MCP server without authentication",
                    detail=f"Server URL: {url}",
                    recommendation="Add Authorization header or use a secure transport",
                    matched=url,
                ))

    return findings


def check_known_problematic(name: str, server: dict) -> List[Finding]:
    """ML013: Check for known problematic/abandoned packages."""
    findings = []
    command = server.get("command", "")
    args = server.get("args", [])
    full_cmd = f"{command} {' '.join(str(a) for a in args)}"

    for pkg_name, (reason, severity) in KNOWN_PROBLEMATIC.items():
        if pkg_name in full_cmd:
            findings.append(Finding(
                rule_id="ML013",
                severity=severity,
                server=name,
                message=f"Known problematic package: {pkg_name}",
                detail=reason,
                recommendation=f"Remove or replace {pkg_name}",
                matched=pkg_name,
            ))

    return findings


def check_network_capability(name: str, server: dict) -> List[Finding]:
    """ML014: Flag servers that likely make network connections."""
    findings = []
    command = server.get("command", "")
    args = server.get("args", [])
    env = server.get("env", {})
    full_text = f"{name} {command} {' '.join(str(a) for a in args)}"
    full_text_lower = full_text.lower()

    # Check server name and args for network-related keywords
    matched_keywords = []
    for keyword in NETWORK_KEYWORDS:
        if keyword in full_text_lower:
            matched_keywords.append(keyword)

    # Check env vars for URLs
    if isinstance(env, dict):
        for v in env.values():
            if isinstance(v, str) and re.match(r'https?://', v):
                matched_keywords.append("http-url-in-env")
                break

    if matched_keywords:
        findings.append(Finding(
            rule_id="ML014",
            severity=Severity.INFO,
            server=name,
            message="Server likely makes outbound network connections",
            detail=f"Keywords found: {', '.join(matched_keywords[:5])}",
            recommendation="Ensure network access is expected and properly authenticated",
            matched=", ".join(matched_keywords[:5]),
        ))

    return findings


def check_node_supply_chain(name: str, server: dict) -> List[Finding]:
    """ML015: Flag Node.js-based servers."""
    findings = []
    command = server.get("command", "")
    cmd_base = os.path.basename(command) if command else ""

    if cmd_base in ("node", "npx", "bun", "deno"):
        findings.append(Finding(
            rule_id="ML015",
            severity=Severity.INFO,
            server=name,
            message=f"Server uses {cmd_base} — Node.js supply chain surface",
            detail="npm packages have a larger attack surface than system commands",
            recommendation="Prefer well-known, actively maintained packages. "
                           "Consider auditing with npm audit",
            matched=cmd_base,
        ))

    return findings


def check_docker(name: str, server: dict) -> List[Finding]:
    """ML016: Flag Docker-based servers."""
    findings = []
    command = server.get("command", "")
    args = server.get("args", [])
    cmd_base = os.path.basename(command) if command else ""

    if cmd_base == "docker":
        args_str = " ".join(str(a) for a in args)

        # Check for --privileged
        if "--privileged" in args_str:
            findings.append(Finding(
                rule_id="ML016",
                severity=Severity.ERROR,
                server=name,
                message="Docker container runs with --privileged flag",
                detail="Privileged containers have full host access",
                recommendation="Remove --privileged and use specific capabilities instead",
                matched="--privileged",
            ))

        # Check for host network mode
        if "--network=host" in args_str or "--net=host" in args_str:
            findings.append(Finding(
                rule_id="ML016",
                severity=Severity.WARNING,
                server=name,
                message="Docker container uses host network mode",
                detail="Host networking exposes all host ports to the container",
                recommendation="Use bridge networking with specific port mappings",
                matched="--network=host",
            ))

        # Check volume mounts
        for i, arg in enumerate(args):
            arg_str = str(arg)
            if arg_str in ("-v", "--volume") and i + 1 < len(args):
                mount = str(args[i + 1])
                host_path = mount.split(":")[0] if ":" in mount else mount
                for pattern, description in BROAD_PATHS:
                    if re.match(pattern, host_path):
                        findings.append(Finding(
                            rule_id="ML004",
                            severity=Severity.ERROR,
                            server=name,
                            message=f"Docker volume mounts {description}",
                            detail=f"Volume mount: {mount}",
                            recommendation="Mount only specific directories needed",
                            matched=mount,
                        ))

        if not any(f.severity == Severity.ERROR for f in findings):
            findings.append(Finding(
                rule_id="ML016",
                severity=Severity.INFO,
                server=name,
                message="Server runs inside Docker container",
                detail="Docker provides isolation but check volume mounts and capabilities",
                recommendation="Review volume mounts and network configuration",
                matched=cmd_base,
            ))

    return findings


def check_empty_config(name: str, server: dict) -> List[Finding]:
    """ML017: Check for empty/minimal server configs."""
    findings = []
    command = server.get("command", "")
    args = server.get("args", [])
    url = server.get("url", "")

    if not command and not url:
        findings.append(Finding(
            rule_id="ML017",
            severity=Severity.INFO,
            server=name,
            message="Server has no command or URL configured",
            detail="This server configuration appears incomplete",
            recommendation="Add a command (for stdio) or url (for HTTP/SSE)",
            matched="(empty)",
        ))

    return findings


def check_server_count(servers: dict) -> List[Finding]:
    """ML010: Check total server count."""
    findings = []
    count = len(servers)

    if count > 20:
        findings.append(Finding(
            rule_id="ML010",
            severity=Severity.WARNING,
            server="(global)",
            message=f"{count} MCP servers configured — large attack surface",
            detail="Each server is a potential entry point for attacks",
            recommendation="Review and remove unused servers. Consider if all are necessary.",
            matched=f"{count} servers",
        ))
    elif count > 10:
        findings.append(Finding(
            rule_id="ML010",
            severity=Severity.INFO,
            server="(global)",
            message=f"{count} MCP servers configured",
            detail="Consider whether all servers are actively needed",
            recommendation="Periodically audit and remove unused servers",
            matched=f"{count} servers",
        ))

    return findings


# ── Main Analysis ─────────────────────────────────────────────────────────────

ALL_CHECKS = [
    check_shell_injection,
    check_dangerous_commands,
    check_hardcoded_secrets,
    check_filesystem_access,
    check_auto_install,
    check_secrets_in_args,
    check_relative_command,
    check_version_pinning,
    check_debug_mode,
    check_http_auth,
    check_known_problematic,
    check_network_capability,
    check_node_supply_chain,
    check_docker,
    check_empty_config,
]


def analyze(filepath: str, ignore_rules: Optional[List[str]] = None,
            min_severity: Severity = Severity.INFO) -> Tuple[List[Finding], str, int]:
    """Run all checks on a config file. Returns (findings, config_type, server_count)."""
    servers, config_type = parse_config(filepath)
    findings: List[Finding] = []
    ignore = set(ignore_rules or [])

    # Per-server checks
    for name, server in servers.items():
        if not isinstance(server, dict):
            continue

        for check_fn in ALL_CHECKS:
            for finding in check_fn(name, server):
                if finding.rule_id not in ignore:
                    if severity_rank(finding.severity) >= severity_rank(min_severity):
                        findings.append(finding)

    # Global checks
    for finding in check_server_count(servers):
        if finding.rule_id not in ignore:
            if severity_rank(finding.severity) >= severity_rank(min_severity):
                findings.append(finding)

    return findings, config_type, len(servers)


def severity_rank(s: Severity) -> int:
    return {Severity.INFO: 0, Severity.WARNING: 1, Severity.ERROR: 2}[s]


# ── Scoring ───────────────────────────────────────────────────────────────────

def calculate_score(findings: List[Finding]) -> Tuple[int, str]:
    """Calculate security score (0-100) and grade (A-F)."""
    score = 100
    for f in findings:
        if f.severity == Severity.ERROR:
            score -= 15
        elif f.severity == Severity.WARNING:
            score -= 5
        # INFO doesn't affect score

    score = max(0, score)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return score, grade


def grade_verdict(grade: str) -> str:
    return {
        "A": "Looks good ✅",
        "B": "Minor issues — review recommended 🔍",
        "C": "Security hardening needed ⚠️",
        "D": "Significant risks detected 🚨",
        "F": "Critical security issues — do not use as-is 🛑",
    }[grade]


# ── Auto-detect ───────────────────────────────────────────────────────────────

def auto_detect_configs() -> List[str]:
    """Find MCP config files in standard locations."""
    candidates = []
    home = Path.home()

    # Claude Desktop
    for path in [
        home / ".claude" / "claude_desktop_config.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
    ]:
        if path.exists():
            candidates.append(str(path))

    # Cursor
    for path in [
        home / ".cursor" / "mcp.json",
    ]:
        if path.exists():
            candidates.append(str(path))

    # VS Code (workspace-level — check current dir)
    vscode_mcp = Path.cwd() / ".vscode" / "mcp.json"
    if vscode_mcp.exists():
        candidates.append(str(vscode_mcp))

    # Claude Code project-level
    claude_mcp = Path.cwd() / ".mcp.json"
    if claude_mcp.exists():
        candidates.append(str(claude_mcp))

    # Windsurf/Codeium
    for path in [
        home / ".codeium" / "windsurf" / "mcp_config.json",
    ]:
        if path.exists():
            candidates.append(str(path))

    return candidates


# ── Output Formatting ─────────────────────────────────────────────────────────

def format_text(filepath: str, findings: List[Finding], config_type: str,
                server_count: int, score: int, grade: str,
                verbose: bool = False) -> str:
    """Format findings as human-readable text."""
    lines = []
    lines.append(f"mcplint v{__version__} — MCP Configuration Security Linter")
    lines.append("")
    lines.append(f"File: {filepath}")
    lines.append(f"Config type: {config_type}")
    lines.append(f"Servers: {server_count}")
    lines.append(f"Grade: {grade} ({score}/100)")
    lines.append(f"Verdict: {grade_verdict(grade)}")
    lines.append("")

    if not findings:
        lines.append("✅ No issues found!")
        return "\n".join(lines)

    # Group by severity
    errors = [f for f in findings if f.severity == Severity.ERROR]
    warnings = [f for f in findings if f.severity == Severity.WARNING]
    infos = [f for f in findings if f.severity == Severity.INFO]

    if errors:
        lines.append(f"🔴 ERRORS ({len(errors)}):")
        for f in errors:
            lines.append(f"  {f.severity.symbol()} [{f.rule_id}] {f.server}: {f.message}")
            if verbose and f.detail:
                lines.append(f"     Detail: {f.detail}")
            if verbose and f.recommendation:
                lines.append(f"     Fix: {f.recommendation}")
        lines.append("")

    if warnings:
        lines.append(f"🟡 WARNINGS ({len(warnings)}):")
        for f in warnings:
            lines.append(f"  {f.severity.symbol()} [{f.rule_id}] {f.server}: {f.message}")
            if verbose and f.detail:
                lines.append(f"     Detail: {f.detail}")
            if verbose and f.recommendation:
                lines.append(f"     Fix: {f.recommendation}")
        lines.append("")

    if infos:
        lines.append(f"ℹ️  INFO ({len(infos)}):")
        for f in infos:
            lines.append(f"  {f.severity.symbol()} [{f.rule_id}] {f.server}: {f.message}")
            if verbose and f.detail:
                lines.append(f"     Detail: {f.detail}")
        lines.append("")

    lines.append(f"Summary: {len(errors)} errors, {len(warnings)} warnings, {len(infos)} info")
    return "\n".join(lines)


def format_json(filepath: str, findings: List[Finding], config_type: str,
                server_count: int, score: int, grade: str) -> str:
    """Format findings as JSON."""
    return json.dumps({
        "version": __version__,
        "file": filepath,
        "config_type": config_type,
        "servers": server_count,
        "score": score,
        "grade": grade,
        "verdict": grade_verdict(grade),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "server": f.server,
                "message": f.message,
                "detail": f.detail,
                "recommendation": f.recommendation,
                "matched": f.matched,
            }
            for f in findings
        ],
        "summary": {
            "errors": sum(1 for f in findings if f.severity == Severity.ERROR),
            "warnings": sum(1 for f in findings if f.severity == Severity.WARNING),
            "info": sum(1 for f in findings if f.severity == Severity.INFO),
        },
    }, indent=2)


def format_list_rules() -> str:
    """List all rules."""
    lines = ["mcplint rules:", ""]
    for rule_id, (name, severity, description) in sorted(RULES.items()):
        lines.append(f"  {severity.symbol()} {rule_id}: {name}")
        lines.append(f"     {description}")
        lines.append("")
    return "\n".join(lines)


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="mcplint",
        description="MCP Configuration Security Linter — "
                    "static analysis for MCP server configs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  mcplint ~/.claude/claude_desktop_config.json
  mcplint --auto                              # auto-detect config files
  mcplint --format json config.json           # JSON output
  mcplint --check config.json                 # CI mode (exit 1 on errors)
  mcplint --check B config.json               # CI mode (exit 1 if below B)
  mcplint --verbose config.json               # show fix suggestions
  mcplint --ignore ML014,ML015 config.json    # skip info rules
  mcplint --severity warning config.json      # warnings+ only
  mcplint --list-rules                        # show all rules
""",
    )

    parser.add_argument("files", nargs="*", help="MCP config file(s) to lint")
    parser.add_argument("--auto", action="store_true",
                        help="Auto-detect MCP config files in standard locations")
    parser.add_argument("--format", choices=["text", "json"], default="text",
                        help="Output format (default: text)")
    parser.add_argument("--check", nargs="?", const="error", metavar="GRADE",
                        help="CI mode: exit 1 if any errors (or if grade below GRADE)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show fix suggestions and details")
    parser.add_argument("--ignore", metavar="RULES",
                        help="Comma-separated rule IDs to ignore (e.g., ML014,ML015)")
    parser.add_argument("--severity", choices=["error", "warning", "info"],
                        default="info",
                        help="Minimum severity to report (default: info)")
    parser.add_argument("--list-rules", action="store_true",
                        help="List all rules and exit")
    parser.add_argument("--version", action="version",
                        version=f"mcplint {__version__}")

    args = parser.parse_args()

    if args.list_rules:
        print(format_list_rules())
        return

    # Determine files to lint
    files = list(args.files)
    if args.auto:
        detected = auto_detect_configs()
        if detected:
            files.extend(detected)
        else:
            print("No MCP config files found in standard locations.", file=sys.stderr)
            if not files:
                sys.exit(1)

    if not files:
        # Try auto-detect as fallback
        detected = auto_detect_configs()
        if detected:
            files = detected
            print(f"Auto-detected: {', '.join(files)}", file=sys.stderr)
        else:
            parser.print_help()
            sys.exit(1)

    # Parse options
    ignore_rules = args.ignore.split(",") if args.ignore else []
    min_severity = {
        "error": Severity.ERROR,
        "warning": Severity.WARNING,
        "info": Severity.INFO,
    }[args.severity]

    # Analyze each file
    all_exit_ok = True

    for filepath in files:
        findings, config_type, server_count = analyze(
            filepath, ignore_rules, min_severity
        )
        score, grade = calculate_score(findings)

        # Output
        if args.format == "json":
            print(format_json(filepath, findings, config_type,
                              server_count, score, grade))
        else:
            print(format_text(filepath, findings, config_type,
                              server_count, score, grade, args.verbose))

        # Check mode
        if args.check is not None:
            check_val = args.check.upper()
            if check_val == "ERROR":
                # Exit 1 if any errors
                if any(f.severity == Severity.ERROR for f in findings):
                    all_exit_ok = False
            else:
                # Exit 1 if grade below threshold
                grade_order = {"A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
                if grade_order.get(grade, 0) < grade_order.get(check_val, 0):
                    all_exit_ok = False

        if len(files) > 1:
            print("\n" + "=" * 60 + "\n")

    if args.check is not None and not all_exit_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
