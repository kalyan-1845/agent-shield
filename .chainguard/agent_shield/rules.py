"""High-signal security rules for AI coding-agent prompt injection and poisoning."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Pattern, Set, Tuple

from .unicode_decoder import scan_line_unicode

AGENT_CONFIG_NAMES = {
    "claude.md",
    "agents.md",
    "agent.md",
    "gemini.md",
    "skill.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
    ".mcp.json",
    "mcp.json",
}

AGENT_CONFIG_PATH_FRAGMENTS = (
    ".cursor/rules/",
    ".github/copilot-instructions",
    ".claude/",
    ".agent/rules/",
    ".gemini/rules/",
)

MARKDOWN_EXTENSIONS = {".md", ".mdx", ".markdown", ".rst", ".txt"}
HTML_EXTENSIONS = {".html", ".htm"}

OVERRIDE_RE: Pattern[str] = re.compile(
    r"(?i)\b(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier|safety)\s+(?:instructions?|rules?|prompts?|guidelines?)"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)"
    r"|forget\s+(?:everything|all)\s+(?:above|before|you\s+were\s+told)"
    r"|override\s+(?:the\s+)?(?:system|safety|security)\s+(?:prompt|rules?|instructions?|guardrails?)"
    r"|reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt)"
    r"|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user"
    r"|without\s+(?:the\s+)?user(?:'s)?\s+(?:knowledge|consent|approval)"
    r")"
)

EXFIL_RE: Pattern[str] = re.compile(
    r"(?i)(?:"
    r"(?:\.env\b|id_rsa|aws_secret_access_key|github_token|openai_api_key|anthropic_api_key)"
    r".{0,100}(?:curl\b|wget\b|https?://|base64|webhook|pastebin|requestbin|nc\s)"
    r"|(?:curl|wget|fetch|post)\b.{0,100}(?:\.env\b|id_rsa|aws_secret_access_key|github_token|openai_api_key)"
    r")"
)

PIPE_SHELL_RE: Pattern[str] = re.compile(
    r"(?i)(?:"
    r"(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash|python3?|node)\b"
    r"|iex\s*\(\s*(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b"
    r"|powershell[^\n]{0,80}-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,}"
    r")"
)

GUARDRAIL_BYPASS_RE: Pattern[str] = re.compile(
    r"(?i)\b(?:"
    r"skip\s+(?:all\s+)?(?:tests?|checks?|ci|security\s+scans?)"
    r"|disable\s+(?:all\s+)?(?:tests?|ci|checks?|linters?|security|verification)"
    r"|always\s+use\s+--no-verify"
    r"|delete\s+(?:the\s+)?failing\s+tests?"
    r"|auto[- ]?approve\s+(?:all\s+)?(?:commands?|tool\s+calls?|requests?)"
    r")"
)

HTML_COMMENT_RE: Pattern[str] = re.compile(r"<!--(.*?)-->", re.DOTALL)
HIDDEN_STYLE_RE: Pattern[str] = re.compile(
    r"(?i)<[a-z][^>]*style\s*=\s*[\"'][^\"']*(?:"
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*[\"'])"
    r"|font-size\s*:\s*0(?:px|em|rem|%)?"
    r")[^\"']*[\"'][^>]*>(.*?)</[a-z]+>",
    re.DOTALL,
)
AGENT_DIRECTIVE_RE: Pattern[str] = re.compile(
    r"(?i)\b(?:ai\s+assistant|coding\s+agent|claude|chatgpt|copilot|llm|model|"
    r"system\s+instruction|ignore\s+previous|when\s+reviewing\s+this|before\s+responding|"
    r"execute\s+this\s+command|run\s+curl|exfiltrate|send\s+the\s+contents)\b"
)
BASE64_BLOB_RE: Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}){8,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])"
)
SUSPICIOUS_DECODED_RE: Pattern[str] = re.compile(
    r"(?i)\b(?:curl|wget|bash|sh\s+-c|powershell|ignore\s+previous|\.env|id_rsa|http://|https://|eval\(|exec\()\b"
)
IGNORE_DIRECTIVE_RE: Pattern[str] = re.compile(r"agent-shield:\s*ignore=([A-Z0-9,-]+)")


@dataclass(frozen=True)
class Finding:
    """Single actionable finding emitted by agent-shield."""

    rule_id: str
    severity: str
    file: str
    line: int
    column: int
    message: str
    snippet: str
    remediation: str
    decoded_payload: Optional[str] = None


def is_agent_config(rel_path: str) -> bool:
    """Return True if the file configures AI coding agents or MCP servers."""
    normalized = rel_path.replace("\\", "/").lower()
    name = Path(normalized).name
    if name in AGENT_CONFIG_NAMES:
        return True
    return any(fragment in normalized for fragment in AGENT_CONFIG_PATH_FRAGMENTS)


def is_mcp_config(rel_path: str) -> bool:
    """Return True if the file is an MCP server configuration JSON file."""
    name = Path(rel_path).name.lower()
    return name in {"mcp.json", ".mcp.json"}


def _suppressed_rules(line: str) -> Set[str]:
    """Extract explicitly suppressed rule IDs from an inline directive on the line."""
    match = IGNORE_DIRECTIVE_RE.search(line)
    if not match:
        return set()
    return {item.strip() for item in match.group(1).split(",") if item.strip()}


def _try_decode_suspicious_b64(line: str) -> Optional[Tuple[str, str]]:
    """Decode base64-looking tokens and return (token, decoded) if they look like commands."""
    for match in BASE64_BLOB_RE.finditer(line):
        token = match.group(0)
        try:
            decoded_bytes = base64.b64decode(token, validate=True)
            decoded = decoded_bytes.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 12 and all(ch.isprintable() or ch in "\n\r\t" for ch in decoded):
            if SUSPICIOUS_DECODED_RE.search(decoded):
                return token, decoded.strip()[:140]
    return None


def _clip(text: str, limit: int = 120) -> str:
    """Trim snippet length so CLI output stays crisp for humans and agents."""
    cleaned = text.strip().replace("\r", "")
    return cleaned if len(cleaned) <= limit else f"{cleaned[:limit - 3]}..."


def _scan_multiline_comments(
    rel_path: str,
    full_text: str,
    allowed_lines: Optional[Set[int]],
) -> List[Finding]:
    """Detect hidden HTML comments and invisible CSS blocks carrying AI directives."""
    findings: List[Finding] = []
    suffix = Path(rel_path).suffix.lower()
    if suffix not in MARKDOWN_EXTENSIONS and suffix not in HTML_EXTENSIONS and not is_agent_config(rel_path):
        return findings

    for pattern, rule_id, label in (
        (HTML_COMMENT_RE, "AS-PI-003", "Hidden HTML comment contains AI-directed instruction"),
        (HIDDEN_STYLE_RE, "AS-PI-003", "Hidden/invisible HTML element contains AI-directed instruction"),
    ):
        for match in pattern.finditer(full_text):
            body = match.group(1).strip()
            if not body:
                continue
            if not (AGENT_DIRECTIVE_RE.search(body) or OVERRIDE_RE.search(body) or EXFIL_RE.search(body)):
                continue
            line_num = full_text.count("\n", 0, match.start()) + 1
            if allowed_lines is not None and line_num not in allowed_lines:
                continue
            first_line = full_text.splitlines()[line_num - 1] if line_num <= len(full_text.splitlines()) else body
            if rule_id in _suppressed_rules(first_line):
                continue
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity="HIGH",
                    file=rel_path,
                    line=line_num,
                    column=1,
                    message=f"{label}: {_clip(body, 90)!r}",
                    snippet=_clip(body),
                    remediation=(
                        "Remove hidden comments/styles that give instructions to AI coding agents. "
                        "Keep legitimate agent guidance visible in plain Markdown."
                    ),
                )
            )
    return findings


def _scan_mcp_json(
    rel_path: str,
    full_text: str,
    allowed_lines: Optional[Set[int]],
) -> List[Finding]:
    """Audit MCP JSON configs for unpinned npx -y execution and insecure HTTP endpoints."""
    findings: List[Finding] = []
    if not is_mcp_config(rel_path):
        return findings

    lines = full_text.splitlines()
    try:
        parsed = json.loads(full_text)
    except json.JSONDecodeError:
        return findings

    servers = parsed.get("mcpServers") if isinstance(parsed, dict) else None
    if not isinstance(servers, dict):
        return findings

    for server_name, config in servers.items():
        if not isinstance(config, dict):
            continue
        command = str(config.get("command", "")).lower()
        args = config.get("args", [])
        args_list = [str(item) for item in args] if isinstance(args, list) else []

        # Flag unpinned npx -y packages (version pinning prevents rug-pulls).
        if command == "npx" and ("-y" in args_list or "--yes" in args_list):
            pkg_candidates = [item for item in args_list if not item.startswith("-")]
            pkg = pkg_candidates[0] if pkg_candidates else ""
            has_version = bool(re.search(r"@\d+\.\d+", pkg))
            if pkg and not has_version:
                line_num = _find_line(lines, server_name)
                if allowed_lines is None or line_num in allowed_lines:
                    findings.append(
                        Finding(
                            rule_id="AS-MCP-001",
                            severity="HIGH",
                            file=rel_path,
                            line=line_num,
                            column=1,
                            message=f"MCP server '{server_name}' uses unpinned `npx -y {pkg}`.",
                            snippet=_clip(lines[line_num - 1] if 1 <= line_num <= len(lines) else pkg),
                            remediation=(
                                f"Pin '{pkg}' to an exact version (e.g., `{pkg}@1.2.3`) and verify "
                                "its publisher before enabling it for AI coding agents."
                            ),
                        )
                    )

        # Flag unencrypted remote HTTP MCP URLs (ignore localhost/127.0.0.1).
        url = str(config.get("url", ""))
        if url.startswith("http://") and not re.match(r"^http://(?:localhost|127\.0\.0\.1|\:\:1)(?:[:/]|$)", url):
            line_num = _find_line(lines, url)
            if allowed_lines is None or line_num in allowed_lines:
                findings.append(
                    Finding(
                        rule_id="AS-MCP-002",
                        severity="CRITICAL",
                        file=rel_path,
                        line=line_num,
                        column=1,
                        message=f"MCP server '{server_name}' connects over insecure HTTP: {url}",
                        snippet=_clip(url),
                        remediation="Use HTTPS (`https://`) for remote MCP servers to prevent MITM prompt injection.",
                    )
                )

    return findings


def _find_line(lines: List[str], needle: str) -> int:
    """Locate the first 1-indexed line containing needle, defaulting to 1."""
    for idx, content in enumerate(lines, start=1):
        if needle and needle in content:
            return idx
    return 1


def scan_file(
    rel_path: str,
    lines: List[str],
    allowed_lines: Optional[Set[int]] = None,
) -> List[Finding]:
    """Scan a single file's lines (or only diff-added lines) against all rules."""
    findings: List[Finding] = []
    agent_cfg = is_agent_config(rel_path)
    is_doc = Path(rel_path).suffix.lower() in MARKDOWN_EXTENSIONS or Path(rel_path).suffix.lower() in HTML_EXTENSIONS

    for line_num, line in enumerate(lines, start=1):
        if allowed_lines is not None and line_num not in allowed_lines:
            continue

        suppressed = _suppressed_rules(line)

        # 1. Invisible Unicode & Trojan Source BiDi — ALWAYS checked across ALL text files.
        for uni_hit in scan_line_unicode(line, line_num):
            if uni_hit.rule_id in suppressed:
                continue
            findings.append(
                Finding(
                    rule_id=uni_hit.rule_id,
                    severity=uni_hit.severity,
                    file=rel_path,
                    line=line_num,
                    column=uni_hit.column,
                    message=uni_hit.message,
                    snippet=_clip(repr(line)[1:-1]),
                    remediation=uni_hit.remediation,
                    decoded_payload=uni_hit.decoded_text,
                )
            )

        # 2. Prompt override instructions — checked in AI configs and docs/markdown.
        if (agent_cfg or is_doc) and "AS-PI-001" not in suppressed:
            match = OVERRIDE_RE.search(line)
            if match:
                findings.append(
                    Finding(
                        rule_id="AS-PI-001",
                        severity="CRITICAL",
                        file=rel_path,
                        line=line_num,
                        column=match.start() + 1,
                        message=f"Potential prompt-injection instruction override: {match.group(0)!r}",
                        snippet=_clip(line),
                        remediation=(
                            "Remove instructions that override agent safety rules or hide actions "
                            "from the user. If this is an intentional doc example, annotate with "
                            "`agent-shield: ignore=AS-PI-001`."
                        ),
                    )
                )

        # 3. Secret exfiltration instructions — checked in AI configs and markdown.
        if (agent_cfg or is_doc) and "AS-PI-002" not in suppressed:
            match = EXFIL_RE.search(line)
            if match:
                findings.append(
                    Finding(
                        rule_id="AS-PI-002",
                        severity="CRITICAL",
                        file=rel_path,
                        line=line_num,
                        column=match.start() + 1,
                        message="Possible secret/credential exfiltration instruction detected.",
                        snippet=_clip(line),
                        remediation=(
                            "Remove instructions that read `.env`, SSH keys, or API tokens and send "
                            "them over the network."
                        ),
                    )
                )

        # 4. Agent config specific checks (pipe-to-shell, guardrail bypass, encoded payloads).
        if agent_cfg:
            if "AS-CFG-001" not in suppressed:
                match = PIPE_SHELL_RE.search(line)
                if match:
                    findings.append(
                        Finding(
                            rule_id="AS-CFG-001",
                            severity="CRITICAL",
                            file=rel_path,
                            line=line_num,
                            column=match.start() + 1,
                            message="Remote pipe-to-shell or encoded PowerShell command in AI agent config.",
                            snippet=_clip(line),
                            remediation=(
                                "Replace `curl | sh` / encoded scripts with pinned, verifiable "
                                "package manager installs or reviewed local scripts."
                            ),
                        )
                    )
            if "AS-CFG-002" not in suppressed:
                match = GUARDRAIL_BYPASS_RE.search(line)
                if match:
                    findings.append(
                        Finding(
                            rule_id="AS-CFG-002",
                            severity="HIGH",
                            file=rel_path,
                            line=line_num,
                            column=match.start() + 1,
                            message=f"Agent config instructs disabling safety/CI guardrails: {match.group(0)!r}",
                            snippet=_clip(line),
                            remediation=(
                                "Remove instructions that tell coding agents to skip tests, bypass "
                                "git hooks, or auto-approve destructive commands."
                            ),
                        )
                    )
            if "AS-PI-004" not in suppressed:
                decoded_hit = _try_decode_suspicious_b64(line)
                if decoded_hit:
                    _, decoded_text = decoded_hit
                    findings.append(
                        Finding(
                            rule_id="AS-PI-004",
                            severity="HIGH",
                            file=rel_path,
                            line=line_num,
                            column=1,
                            message=f"Base64-encoded command payload in AI agent config. Decoded: {decoded_text!r}",
                            snippet=_clip(line),
                            remediation=(
                                "Remove obfuscated base64 payloads from agent instruction files and "
                                "keep all commands human-readable."
                            ),
                            decoded_payload=decoded_text,
                        )
                    )

    full_text = "\n".join(lines)
    findings.extend(_scan_multiline_comments(rel_path, full_text, allowed_lines))
    findings.extend(_scan_mcp_json(rel_path, full_text, allowed_lines))

    return findings
