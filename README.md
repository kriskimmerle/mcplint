# mcplint

**Static security linter for MCP (Model Context Protocol) configuration files.**

Checks `claude_desktop_config.json`, Cursor `mcp.json`, VS Code `mcp.json`, and other MCP config formats for security issues, misconfigurations, and best practice violations.

Zero dependencies. Stdlib only. Single file.

## Why?

MCP servers are booming — but most developers copy-paste config snippets from READMEs without reviewing them. Common problems:

- **Hardcoded API keys** in config files (committed to repos, shared in Slack)
- **`npx -y`** auto-installs unvetted npm packages from the registry
- **`bash -c "curl | sh"`** in server commands (arbitrary code execution)
- **`/` or `~`** as filesystem root (server can read your SSH keys, `.env` files, everything)
- **`--privileged` Docker containers** with host filesystem mounts
- **No auth on HTTP MCP servers** (anyone on the network can connect)

Existing MCP security tools (Cisco mcp-scanner, Invariant mcp-scan) do **dynamic** analysis — they require running servers. mcplint does **static** analysis of the config files themselves, catching issues before any server starts.

## Install

```bash
# Just download it
curl -o mcplint.py https://raw.githubusercontent.com/kriskimmerle/mcplint/main/mcplint.py

# Or clone
git clone https://github.com/kriskimmerle/mcplint.git
cd mcplint
```

No `pip install`. No dependencies. Just Python 3.8+.

## Usage

```bash
# Lint a specific config file
python3 mcplint.py ~/.claude/claude_desktop_config.json

# Auto-detect config files (Claude Desktop, Cursor, VS Code, etc.)
python3 mcplint.py --auto

# Verbose output with fix suggestions
python3 mcplint.py --verbose config.json

# JSON output for automation
python3 mcplint.py --format json config.json

# CI mode — exit 1 if any errors
python3 mcplint.py --check config.json

# CI mode — exit 1 if grade below B
python3 mcplint.py config.json --check B

# Filter by severity
python3 mcplint.py --severity warning config.json

# Ignore specific rules
python3 mcplint.py --ignore ML014,ML015 config.json

# List all rules
python3 mcplint.py --list-rules
```

## What It Checks

### 🔴 Errors (Security Critical)

| Rule | Name | Description |
|------|------|-------------|
| ML001 | Shell Injection Risk | Command uses `sh`/`bash`/`cmd` or args contain `\|`, `;`, `` ` ``, `$()` |
| ML002 | Dangerous Command | `curl \| bash`, `rm -rf /`, `sudo`, `eval`, `exec` in commands |
| ML003 | Hardcoded Secret | API keys, tokens, passwords hardcoded in env vars (detects 20+ patterns) |
| ML004 | Overly Broad Filesystem Access | Server has access to `/`, `~`, `/home`, or other root-level paths |
| ML005 | Unvetted Auto-Install | `npx -y` with unknown packages, `pip install` in commands |
| ML006 | Secret in Arguments | `--api-key=sk_live_...`, `--token=ghp_...` in command args |

### 🟡 Warnings (Best Practices)

| Rule | Name | Description |
|------|------|-------------|
| ML007 | Relative/Bare Command | Command not an absolute path — PATH hijacking risk |
| ML008 | Unpinned Package Version | npm/pip packages without version pinning |
| ML009 | Debug Mode Enabled | `--debug`, `DEBUG=true` in production config |
| ML010 | Excessive Server Count | 10+ MCP servers increases attack surface |
| ML011 | HTTP Server Without Auth | HTTP/SSE server without Authorization header |
| ML012 | Writable Sensitive Paths | Access to `.ssh`, `.aws`, `.env`, `.gnupg`, etc. |
| ML013 | Deprecated/Abandoned Package | Server uses a known problematic package |

### ℹ️ Info (Awareness)

| Rule | Name | Description |
|------|------|-------------|
| ML014 | Network-Capable Server | Server likely makes outbound connections |
| ML015 | Node.js Supply Chain Surface | Server uses node/npx (larger attack surface) |
| ML016 | Docker Execution | Checks for `--privileged`, host networking, volume mounts |
| ML017 | Empty Server Configuration | Server has no command or URL |

## Secret Detection

mcplint detects 20+ secret patterns including:

- OpenAI API keys (`sk-...`, `sk-proj-...`)
- Anthropic API keys (`sk-ant-...`)
- GitHub tokens (`ghp_...`, `github_pat_...`)
- AWS access keys (`AKIA...`)
- Slack tokens (`xoxb-...`, `xoxp-...`)
- Stripe keys (`sk_live_...`, `sk_test_...`)
- Database connection strings (PostgreSQL, MySQL, MongoDB, Redis)
- JWTs, private keys, SendGrid, Mailgun, Mailchimp keys

## Grading

| Grade | Score | Verdict |
|-------|-------|---------|
| A | 90-100 | Looks good ✅ |
| B | 75-89 | Minor issues — review recommended 🔍 |
| C | 60-74 | Security hardening needed ⚠️ |
| D | 40-59 | Significant risks detected 🚨 |
| F | 0-39 | Critical security issues — do not use as-is 🛑 |

Scoring: Each ERROR deducts 15 points, each WARNING deducts 5 points. INFO items don't affect the score.

## Supported Config Formats

mcplint auto-detects config structure from any of these formats:

| Client | Config File | Location |
|--------|-------------|----------|
| Claude Desktop | `claude_desktop_config.json` | `~/.claude/` or `~/Library/Application Support/Claude/` |
| Cursor | `mcp.json` | `~/.cursor/` |
| VS Code | `mcp.json` | `.vscode/` (workspace-level) |
| Claude Code | `.mcp.json` | Project root |
| Windsurf | `mcp_config.json` | `~/.codeium/windsurf/` |
| Generic | Any `.json` | With `mcpServers`, `servers`, or `mcp.servers` key |

Both `stdio` (command-based) and `http`/`sse` (URL-based) server types are supported.

## CI/CD Integration

### GitHub Actions

```yaml
- name: Lint MCP Config
  run: |
    curl -sO https://raw.githubusercontent.com/kriskimmerle/mcplint/main/mcplint.py
    python3 mcplint.py --check .mcp.json
```

### Pre-commit

```bash
# In your CI or pre-commit hook
python3 mcplint.py --check B --format json .vscode/mcp.json
```

## Example Output

```
mcplint v1.0.0 — MCP Configuration Security Linter

File: claude_desktop_config.json
Config type: claude-desktop
Servers: 5
Grade: D (40/100)
Verdict: Significant risks detected 🚨

🔴 ERRORS (4):
  🔴 [ML003] github: Hardcoded GitHub personal access token in env var GITHUB_TOKEN
  🔴 [ML001] shell-exec: Command uses shell interpreter: bash
  🔴 [ML004] filesystem: Overly broad filesystem access: home directory (~)
  🔴 [ML006] stripe: Stripe live key found in command arguments

🟡 WARNINGS (3):
  🟡 [ML005] brave-search: npx -y auto-installs packages without confirmation
  🟡 [ML009] dev-server: Debug environment variable: DEBUG=true
  🟡 [ML008] custom-tool: npm package 'mcp-custom' not version-pinned

Summary: 4 errors, 3 warnings, 2 info
```

## Why Not Use...

| Tool | Approach | Limitations |
|------|----------|-------------|
| [mcp-scan](https://github.com/invariantlabs-ai/mcp-scan) | Dynamic runtime scanning | Requires running servers, has dependencies |
| [mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) | Dynamic + LLM analysis | Requires running servers, needs API keys |
| Manual review | Reading JSON | Misses subtle patterns, doesn't scale |
| **mcplint** | **Static config analysis** | **Zero deps, instant, catches config-level issues** |

mcplint complements dynamic scanners — run mcplint first to catch config issues, then use dynamic tools for runtime behavior.

## License

MIT
