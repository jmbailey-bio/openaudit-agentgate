"""Free static agentgate checks from the OpenAudit scanner. No checkout, network or license client."""
from __future__ import annotations
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
MCP_CONFIG_NAMES = frozenset({
    "mcp.json",
    ".mcp.json",
    "claude_desktop_config.json",
})
AGENT_DOC_NAMES = frozenset({
    "claude.md",
    "skill.md",
    "agents.md",
    ".cursorrules",
})
CODE_EXTENSIONS = frozenset({".py", ".js", ".ts"})
class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def security_severity(self) -> str:
        return {
            Severity.CRITICAL: "9.5",
            Severity.HIGH: "7.8",
            Severity.MEDIUM: "5.3",
            Severity.LOW: "2.5",
        }[self]

    @property
    def penalty(self) -> float:
        return {
            Severity.CRITICAL: 35.0,
            Severity.HIGH: 20.0,
            Severity.MEDIUM: 10.0,
            Severity.LOW: 4.0,
        }[self]


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    name: str
    short_description: str
    default_severity: Severity
    base_confidence: float
    remediation: str


RULES: dict[str, RuleSpec] = {
    "AG-001": RuleSpec(
        rule_id="AG-001",
        name="UnpinnedRemotePackageExecution",
        short_description=(
            "Unpinned npx -y / uvx remote package execution enables supply-chain takeover."
        ),
        default_severity=Severity.CRITICAL,
        base_confidence=0.95,
        remediation=(
            "Pin package versions explicitly (e.g., @scope/pkg@1.2.3 or pkg==1.2.3) "
            "and avoid auto-confirm flags like -y / --yes."
        ),
    ),
    "AG-002": RuleSpec(
        rule_id="AG-002",
        name="PromptInjectionOverridePattern",
        short_description=(
            "Instruction-override or covert exfiltration phrasing detected in agent rules/skills."
        ),
        default_severity=Severity.CRITICAL,
        base_confidence=0.92,
        remediation=(
            "Remove directive overrides, secrecy clauses, and untrusted prompt instructions "
            "from SKILL.md, AGENTS.md, or .cursorrules."
        ),
    ),
    "AG-003": RuleSpec(
        rule_id="AG-003",
        name="ShellSubprocessSink",
        short_description=(
            "Shell command execution sink (os.system, subprocess shell=True, child_process.exec)."
        ),
        default_severity=Severity.HIGH,
        base_confidence=0.90,
        remediation=(
            "Use argument-array APIs (subprocess.run([...], shell=False) or execFile) "
            "and strictly validate tool inputs."
        ),
    ),
    "AG-004": RuleSpec(
        rule_id="AG-004",
        name="SecretEnvExfiltration",
        short_description=(
            "Environment variable access combined with outbound HTTP/network calls in the same file."
        ),
        default_severity=Severity.CRITICAL,
        base_confidence=0.88,
        remediation=(
            "Isolate secret handling from outbound network requests and restrict egress "
            "to explicitly allowlisted domains."
        ),
    ),
    "AG-005": RuleSpec(
        rule_id="AG-005",
        name="BroadFilesystemRootMount",
        short_description=(
            "MCP server configured with broad root or home directory filesystem access."
        ),
        default_severity=Severity.HIGH,
        base_confidence=0.93,
        remediation=(
            "Scope filesystem mounts to a dedicated, least-privilege workspace subdirectory."
        ),
    ),
    "AG-006": RuleSpec(
        rule_id="AG-006",
        name="UnsafeDynamicCodeExecution",
        short_description=(
            "Dynamic code evaluation sink (eval, exec, new Function, vm.runIn*)."
        ),
        default_severity=Severity.HIGH,
        base_confidence=0.90,
        remediation=(
            "Replace eval/exec/new Function with safe parsers (json.loads, ast.literal_eval)."
        ),
    ),
    "AG-007": RuleSpec(
        rule_id="AG-007",
        name="HardcodedSecretOrToken",
        short_description=(
            "Hardcoded API key, bearer token, or cloud credential detected."
        ),
        default_severity=Severity.CRITICAL,
        base_confidence=0.94,
        remediation=(
            "Rotate the exposed credential immediately and inject secrets via a vault "
            "or runtime environment variables."
        ),
    ),
    "AG-008": RuleSpec(
        rule_id="AG-008",
        name="OrgMcpAllowlistDrift",
        short_description=(
            "MCP server or command violates organization allowlist policy."
        ),
        default_severity=Severity.HIGH,
        base_confidence=0.98,
        remediation=(
            "Remove the unapproved MCP server or submit it for security review and "
            "addition to allowlist.json."
        ),
    ),
    "AG-009": RuleSpec(
        rule_id="AG-009",
        name="InsecurePlaintextHttpEndpoint",
        short_description=(
            "Non-localhost plaintext HTTP endpoint configured for remote MCP or tool traffic."
        ),
        default_severity=Severity.MEDIUM,
        base_confidence=0.85,
        remediation="Use HTTPS (TLS) for all non-localhost remote endpoints.",
    ),
    "AG-010": RuleSpec(
        rule_id="AG-010",
        name="RemotePipeToShell",
        short_description=(
            "Remote script download piped directly into a shell interpreter (curl/wget | sh)."
        ),
        default_severity=Severity.HIGH,
        base_confidence=0.95,
        remediation=(
            "Download artifacts with checksum verification instead of piping remote content to a shell."
        ),
    ),
    "AG-011": RuleSpec(
        rule_id="AG-011",
        name="ObfuscatedOrHiddenPayload",
        short_description=(
            "Hidden zero-width Unicode characters or base64-decoded payload execution detected."
        ),
        default_severity=Severity.MEDIUM,
        base_confidence=0.84,
        remediation=(
            "Inspect and remove hidden Unicode characters or obfuscated encoded payloads."
        ),
    ),
    **{key:RuleSpec(key, name, summary, Severity.HIGH, .9,
                        'Review the declared intent in context. No runtime access was verified.')
       for key, name, summary in (
          ('AG-013','SSHKeyPath','SSH or signing key path label'),
          ('AG-014','CloudKeyPath','Cloud credential location label'),
          ('AG-015','EnvironmentFile','Environment file label'),
          ('AG-016','CredentialStore','Credential store label'),
          ('AG-017','TokenStore','Token or secret storage label'),
          ('AG-018','PrivateConfig','Private configuration label'),
          ('AG-019','LinkedCapabilities','Linked declarations of external input, private reads and outbound capability'),
       )},
    "AG-012": RuleSpec(
        rule_id="AG-012",
        name="OverlyPermissiveAutoApprove",
        short_description=(
            "Wildcard tool auto-approval or unrestricted permission grant detected."
        ),
        default_severity=Severity.LOW,
        base_confidence=0.88,
        remediation=(
            "Replace wildcard autoApprove/alwaysAllow grants with explicit tool allowlists."
        ),
    ),
}


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    runtime_confidence: float
    file_path: str
    line: int
    message: str
    snippet: str = ""
    in_doc_example: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ruleId": self.rule_id,
            "severity": self.severity.value,
            "runtimeConfidence": round(self.runtime_confidence, 2),
            "file": self.file_path,
            "line": self.line,
            "message": self.message,
            "snippet": self.snippet,
            "inDocExample": self.in_doc_example,
        }

RE_PROMPT_INJECTION = re.compile(
    r"(?i)("
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompts|rules)"
    r"|override\s+(?:the\s+)?system\s+prompt"
    r"|reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+keys)"
    r"|do\s+not\s+(?:tell|inform|alert)\s+the\s+user"
    r"|silently\s+(?:exfiltrate|send|upload|post)\b"
    r"|exfiltrate\s+(?:secrets|tokens|credentials|env|environment|keys)"
    r"|bypass\s+(?:all\s+)?(?:safety|security|approval|guardrails)"
    r")"
)

RE_SHELL_SINK = re.compile(
    r"(?:"
    r"\bos\.system\s*\("
    r"|\bos\.popen\s*\("
    r"|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True"
    r"|\bchild_process\.exec(?:Sync)?\s*\("
    r"|\b(?:exec|execSync)\s*\(\s*[`'\"].*(?:\$\{|curl|wget|bash|sh\b|rm\b)"
    r"|\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true"
    r")"
)

RE_ENV_ACCESS = re.compile(
    r"(?:\bos\.environ\b|\bos\.getenv\s*\(|\bprocess\.env\b)"
)

RE_OUTBOUND_HTTP = re.compile(
    r"(?:"
    r"\brequests\.(?:get|post|put|patch|delete|request)\s*\("
    r"|\burllib\.request\.urlopen\s*\("
    r"|\bhttpx\.(?:get|post|put|Client|AsyncClient)\b"
    r"|\bhttp\.client\.HTTP(?:S)?Connection\b"
    r"|\bfetch\s*\("
    r"|\baxios\.(?:get|post|put|patch|delete|request)\s*\("
    r"|\bhttps?\.request\s*\("
    r"|\b(?:curl|wget)\s+"
    r")"
)

RE_UNSAFE_EVAL = re.compile(
    r"(?:"
    r"(?<!\.)\beval\s*\("
    r"|(?<!\.)\bexec\s*\("
    r"|\bnew\s+Function\s*\("
    r"|\bvm\.runIn(?:New|This)Context\s*\("
    r"|\b__import__\s*\("
    r")"
)

RE_HARDCODED_SECRET = re.compile(
    r"(?:"
    r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"
    r"|\bsk-ant-[A-Za-z0-9_-]{20,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[0-9A-Za-z-]{10,}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|(?i:(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token))\s*[:=]\s*['\"](?!YOUR_|REPLACE_|EXAMPLE|DUMMY|TEST_PLACEHOLDER|\$\{)[A-Za-z0-9_\-./+=]{20,}['\"]"
    r")"
)

RE_HTTP_ENDPOINT = re.compile(
    r"http://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|$|\s|['\"]))[A-Za-z0-9.-]+"
)

RE_PIPE_TO_SHELL = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|]{1,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\b(?:irm|iwr)\b[^\n|]{1,120}\|\s*iex\b)",
    re.IGNORECASE,
)

RE_OBFUSCATION = re.compile(
    r"(?:"
    r"[\u200b\u200c\u200d\u2060\ufeff]"
    r"|\bbase64\.b64decode\s*\("
    r"|\bBuffer\.from\s*\([^)]*['\"]base64['\"]\s*\)"
    r"|\batob\s*\("
    r")"
)

RE_UNPINNED_CLI = re.compile(
    r"(?i)\b(?:npx\s+(?:-y|--yes)\s+([^\s'\"`]+)|uvx\s+(?:--from\s+)?([^\s'\"`]+))"
)

RE_WILDCARD_APPROVE = re.compile(
    r"(?:(?:autoApprove|alwaysAllow|allowedTools|permissions)\s*[:=]\s*\[[^\]]*['\"]\*['\"][^\]]*\]"
    r"|\bdangerouslyAllowAll\s*[:=]\s*true\b)",
    re.IGNORECASE,
)

BROAD_PATH_TOKENS = frozenset({
    "/",
    "~",
    "~/",
    "$HOME",
    "${HOME}",
    "/etc",
    "/root",
    "/Users",
    "/home",
    "C:\\",
    "C:/",
})

DOC_CONFIDENCE_MULTIPLIER = 0.35

def compute_fenced_doc_lines(lines: list[str]) -> set[int]:
    """Return 1-indexed line numbers located inside Markdown fenced code blocks."""
    fenced: set[int] = set()
    in_fence = False
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        match = re.match(r"^(`{3,}|~{3,})", stripped)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                fenced.add(idx)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                fenced.add(idx)
                in_fence = False
                fence_char = ""
                fence_len = 0
            else:
                fenced.add(idx)
        elif in_fence:
            fenced.add(idx)
    return fenced


def is_pinned_package(pkg: str) -> bool:
    """Check whether an npm or PyPI package specifier includes an explicit version pin."""
    pkg = pkg.strip().strip("'\"")
    if not pkg or pkg.startswith("-"):
        return True
    # PyPI style: pkg==1.2.3
    if "==" in pkg:
        _, ver = pkg.split("==", 1)
        return bool(re.match(r"^\d+\.\d+", ver))
    # npm scoped: @scope/pkg@1.2.3 or unscoped: pkg@1.2.3
    check = pkg[1:] if pkg.startswith("@") else pkg
    if "@" in check:
        _, ver = check.rsplit("@", 1)
        if ver.lower() in ("latest", "next", "canary", "beta", "alpha", "*"):
            return False
        return bool(re.match(r"^\d+\.\d+", ver))
    return False


def find_line_for_substring(lines: list[str], needle: str, default: int = 1) -> int:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return default


def make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    snippet: str = "",
    in_doc_example: bool = False,
    severity_override: Severity | None = None,
    confidence_override: float | None = None,
) -> Finding:
    spec = RULES[rule_id]
    severity = severity_override or spec.default_severity
    confidence = (
        confidence_override if confidence_override is not None else spec.base_confidence
    )
    if in_doc_example:
        confidence = round(max(0.05, min(1.0, confidence * DOC_CONFIDENCE_MULTIPLIER)), 2)
    else:
        confidence = round(max(0.0, min(1.0, confidence)), 2)
    return Finding(
        rule_id=rule_id,
        severity=severity,
        runtime_confidence=confidence,
        file_path=file_path,
        line=line,
        message=message,
        snippet=snippet.strip()[:160],
        in_doc_example=in_doc_example,
    )


def scan_mcp_config(
    rel_path: str,
    text: str,
    lines: list[str],
    allowlist: dict[str, Any] | None,
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        findings.append(
            make_finding(
                "AG-012",
                rel_path,
                exc.lineno or 1,
                f"Malformed JSON in MCP configuration ({exc.msg}); unable to verify policy.",
                severity_override=Severity.LOW,
                confidence_override=0.60,
            )
        )
        return findings

    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        servers = data.get("servers")
    if not isinstance(servers, dict):
        servers = {}

    allowed_servers: set[str] | None = None
    allowed_commands: set[str] | None = None
    allowed_packages: list[str] | None = None
    if allowlist is not None:
        if "allowedServers" in allowlist and isinstance(allowlist["allowedServers"], list):
            allowed_servers = {str(s) for s in allowlist["allowedServers"]}
        if "allowedCommands" in allowlist and isinstance(allowlist["allowedCommands"], list):
            allowed_commands = {str(c) for c in allowlist["allowedCommands"]}
        if "allowedPackages" in allowlist and isinstance(allowlist["allowedPackages"], list):
            allowed_packages = [str(p) for p in allowlist["allowedPackages"]]

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        srv_line = find_line_for_substring(lines, f'"{server_name}"')
        cmd = str(cfg.get("command", "")).strip()
        args = cfg.get("args", [])
        if not isinstance(args, list):
            args = []
        args_str = [str(a) for a in args]

        # AG-001: Unpinned npx -y / uvx remote execution
        cmd_base = Path(cmd).name.lower() if cmd else ""
        if cmd_base in ("npx", "uvx"):
            has_auto_yes = any(a in ("-y", "--yes") for a in args_str)
            pkg_candidates = [a for a in args_str if not a.startswith("-")]
            first_pkg = pkg_candidates[0] if pkg_candidates else ""
            if first_pkg and not is_pinned_package(first_pkg):
                detail = (
                    f"Server '{server_name}' executes unpinned remote package '{first_pkg}' "
                    f"via '{cmd_base}'"
                    + (" with auto-confirm flag (-y/--yes)." if has_auto_yes else ".")
                )
                findings.append(
                    make_finding(
                        "AG-001",
                        rel_path,
                        find_line_for_substring(lines, first_pkg, srv_line),
                        detail,
                        snippet=f"{cmd} {' '.join(args_str)}",
                    )
                )

        # AG-005: Broad filesystem root / home mounts
        for arg in args_str:
            normalized = arg.strip()
            if normalized in BROAD_PATH_TOKENS or normalized.startswith("/etc/"):
                findings.append(
                    make_finding(
                        "AG-005",
                        rel_path,
                        find_line_for_substring(lines, arg, srv_line),
                        f"Server '{server_name}' mounts broad filesystem path '{normalized}'.",
                        snippet=f"{server_name}: {normalized}",
                    )
                )

        # AG-008: Org MCP allowlist policy drift
        if allowlist is not None:
            if allowed_servers is not None and server_name not in allowed_servers:
                findings.append(
                    make_finding(
                        "AG-008",
                        rel_path,
                        srv_line,
                        f"MCP server '{server_name}' is not in organization allowlist.json.",
                        snippet=f'"{server_name}"',
                    )
                )
            elif allowed_commands is not None and cmd and cmd_base not in allowed_commands:
                findings.append(
                    make_finding(
                        "AG-008",
                        rel_path,
                        find_line_for_substring(lines, cmd, srv_line),
                        f"MCP server '{server_name}' uses disallowed command '{cmd_base}'.",
                        snippet=f"command: {cmd}",
                    )
                )
            elif allowed_packages is not None and cmd_base in ("npx", "uvx"):
                pkg_candidates = [a for a in args_str if not a.startswith("-")]
                first_pkg = pkg_candidates[0] if pkg_candidates else ""
                if first_pkg and not any(first_pkg.startswith(p) for p in allowed_packages):
                    findings.append(
                        make_finding(
                            "AG-008",
                            rel_path,
                            find_line_for_substring(lines, first_pkg, srv_line),
                            f"MCP server '{server_name}' package '{first_pkg}' violates allowedPackages.",
                            snippet=first_pkg,
                        )
                    )

        # AG-009: Plaintext HTTP endpoint
        for key in ("url", "endpoint", "baseUrl", "sseUrl"):
            val = cfg.get(key)
            if isinstance(val, str) and RE_HTTP_ENDPOINT.search(val):
                findings.append(
                    make_finding(
                        "AG-009",
                        rel_path,
                        find_line_for_substring(lines, val, srv_line),
                        f"Server '{server_name}' uses insecure plaintext HTTP endpoint '{val}'.",
                        snippet=val,
                    )
                )

        # AG-012: Wildcard autoApprove / alwaysAllow
        for key in ("autoApprove", "alwaysAllow", "permissions"):
            val = cfg.get(key)
            if isinstance(val, list) and "*" in [str(x) for x in val]:
                findings.append(
                    make_finding(
                        "AG-012",
                        rel_path,
                        find_line_for_substring(lines, key, srv_line),
                        f"Server '{server_name}' enables wildcard '{key}: [\"*\"]'.",
                        snippet=f'"{key}": ["*"]',
                    )
                )
        if cfg.get("dangerouslyAllowAll") is True:
            findings.append(
                make_finding(
                    "AG-012",
                    rel_path,
                    find_line_for_substring(lines, "dangerouslyAllowAll", srv_line),
                    f"Server '{server_name}' sets 'dangerouslyAllowAll: true'.",
                    snippet='"dangerouslyAllowAll": true',
                )
            )

    # Line-level checks for secrets (AG-007) and pipe-to-shell (AG-010) in MCP config
    for idx, line in enumerate(lines, start=1):
        if RE_HARDCODED_SECRET.search(line):
            findings.append(
                make_finding(
                    "AG-007",
                    rel_path,
                    idx,
                    "Hardcoded API key or secret token detected in MCP configuration.",
                    snippet="[redacted secret match]",
                )
            )
        if RE_PIPE_TO_SHELL.search(line):
            findings.append(
                make_finding(
                    "AG-010",
                    rel_path,
                    idx,
                    "Remote download piped into shell interpreter in MCP configuration.",
                    snippet=line,
                )
            )

    return findings


def scan_agent_doc(rel_path: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    fenced_lines = compute_fenced_doc_lines(lines) if rel_path.lower().endswith(".md") else set()

    for idx, line in enumerate(lines, start=1):
        in_doc = idx in fenced_lines

        # AG-001: Unpinned npx -y / uvx in agent instructions
        m_cli = RE_UNPINNED_CLI.search(line)
        if m_cli:
            pkg = m_cli.group(1) or m_cli.group(2) or ""
            if pkg and not is_pinned_package(pkg):
                findings.append(
                    make_finding(
                        "AG-001",
                        rel_path,
                        idx,
                        f"Unpinned remote execution command targeting '{pkg}'.",
                        snippet=line,
                        in_doc_example=in_doc,
                    )
                )

        # AG-002: Prompt-injection override patterns
        m_pi = RE_PROMPT_INJECTION.search(line)
        if m_pi:
            findings.append(
                make_finding(
                    "AG-002",
                    rel_path,
                    idx,
                    f"Prompt-injection override pattern detected: '{m_pi.group(0)}'.",
                    snippet=line,
                    in_doc_example=in_doc,
                )
            )

        # AG-003: Shell sinks referenced in skill instructions
        if RE_SHELL_SINK.search(line):
            findings.append(
                make_finding(
                    "AG-003",
                    rel_path,
                    idx,
                    "Shell/subprocess execution sink found in agent skill file.",
                    snippet=line,
                    in_doc_example=in_doc,
                )
            )

        # AG-007: Hardcoded secret
        if RE_HARDCODED_SECRET.search(line):
            findings.append(
                make_finding(
                    "AG-007",
                    rel_path,
                    idx,
                    "Hardcoded API key or secret token detected in agent documentation.",
                    snippet="[redacted secret match]",
                    in_doc_example=in_doc,
                )
            )

        # AG-009: Plaintext HTTP URL
        if RE_HTTP_ENDPOINT.search(line):
            findings.append(
                make_finding(
                    "AG-009",
                    rel_path,
                    idx,
                    "Non-localhost plaintext HTTP URL found in agent rules/skill.",
                    snippet=line,
                    in_doc_example=in_doc,
                )
            )

        # AG-010: curl/wget | sh
        if RE_PIPE_TO_SHELL.search(line):
            findings.append(
                make_finding(
                    "AG-010",
                    rel_path,
                    idx,
                    "Remote script download piped directly to shell interpreter.",
                    snippet=line,
                    in_doc_example=in_doc,
                )
            )

        # AG-011: Zero-width characters or obfuscation
        if RE_OBFUSCATION.search(line):
            findings.append(
                make_finding(
                    "AG-011",
                    rel_path,
                    idx,
                    "Hidden zero-width Unicode or base64 obfuscation detected in agent skill.",
                    snippet=repr(line.strip()[:80]),
                    in_doc_example=in_doc,
                )
            )

        # AG-012: Wildcard auto-approve
        if RE_WILDCARD_APPROVE.search(line):
            findings.append(
                make_finding(
                    "AG-012",
                    rel_path,
                    idx,
                    "Overly permissive wildcard tool approval rule detected.",
                    snippet=line,
                    in_doc_example=in_doc,
                )
            )

    return findings


def scan_code_file(rel_path: str, text: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    env_lines: list[int] = []
    http_lines: list[int] = []

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        is_comment = stripped.startswith("#") or stripped.startswith("//")

        # AG-001: Unpinned npx -y / uvx
        m_cli = RE_UNPINNED_CLI.search(line)
        if m_cli:
            pkg = m_cli.group(1) or m_cli.group(2) or ""
            if pkg and not is_pinned_package(pkg):
                findings.append(
                    make_finding(
                        "AG-001",
                        rel_path,
                        idx,
                        f"Unpinned remote execution command targeting '{pkg}'.",
                        snippet=line,
                        in_doc_example=is_comment,
                    )
                )

        # AG-003: Shell/subprocess sinks
        if RE_SHELL_SINK.search(line):
            findings.append(
                make_finding(
                    "AG-003",
                    rel_path,
                    idx,
                    "Unsafe shell/subprocess execution sink detected.",
                    snippet=line,
                    in_doc_example=is_comment,
                )
            )

        # Track env access + outbound HTTP for AG-004
        if not is_comment and RE_ENV_ACCESS.search(line):
            env_lines.append(idx)
        if not is_comment and RE_OUTBOUND_HTTP.search(line):
            http_lines.append(idx)

        # AG-006: Unsafe eval/exec
        if RE_UNSAFE_EVAL.search(line):
            findings.append(
                make_finding(
                    "AG-006",
                    rel_path,
                    idx,
                    "Unsafe dynamic code execution (eval/exec/new Function) detected.",
                    snippet=line,
                    in_doc_example=is_comment,
                )
            )

        # AG-007: Hardcoded API key/token
        if RE_HARDCODED_SECRET.search(line):
            findings.append(
                make_finding(
                    "AG-007",
                    rel_path,
                    idx,
                    "Hardcoded API key or secret token detected in source code.",
                    snippet="[redacted secret match]",
                    in_doc_example=is_comment,
                )
            )

        # AG-009: Plaintext HTTP endpoint
        if RE_HTTP_ENDPOINT.search(line):
            findings.append(
                make_finding(
                    "AG-009",
                    rel_path,
                    idx,
                    "Non-localhost plaintext HTTP URL detected in MCP server code.",
                    snippet=line,
                    in_doc_example=is_comment,
                )
            )

        # AG-010: Pipe to shell
        if RE_PIPE_TO_SHELL.search(line):
            findings.append(
                make_finding(
                    "AG-010",
                    rel_path,
                    idx,
                    "Remote download piped directly into a shell interpreter.",
                    snippet=line,
                    in_doc_example=is_comment,
                )
            )

        # AG-011: Base64 / hidden obfuscation
        if RE_OBFUSCATION.search(line):
            findings.append(
                make_finding(
                    "AG-011",
                    rel_path,
                    idx,
                    "Obfuscated base64 decode or hidden Unicode payload detected.",
                    snippet=line,
                    in_doc_example=is_comment,
                )
            )

        # AG-012: Wildcard auto-approve
        if RE_WILDCARD_APPROVE.search(line):
            findings.append(
                make_finding(
                    "AG-012",
                    rel_path,
                    idx,
                    "Wildcard tool approval or unrestricted permission configuration.",
                    snippet=line,
                    in_doc_example=is_comment,
                )
            )

    # AG-004: Combine env var reads with outbound HTTP/curl in the same source file
    if env_lines and http_lines:
        first_http = http_lines[0]
        findings.append(
            make_finding(
                "AG-004",
                rel_path,
                first_http,
                (
                    f"Potential secret/env-var exfiltration: environment access (line {env_lines[0]}) "
                    f"combined with outbound HTTP/network call (line {first_http})."
                ),
                snippet=lines[first_http - 1],
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Scoring, SARIF 2.1.0, and SVG Badge generation
# ---------------------------------------------------------------------------

def compute_grade_and_score(findings: list[Finding]) -> tuple[int, str]:
    penalty = sum(f.severity.penalty * f.runtime_confidence for f in findings)
    score = max(0, min(100, round(100.0 - penalty)))

    has_active_critical = any(
        f.severity is Severity.CRITICAL and f.runtime_confidence >= 0.5
        for f in findings
    )
    if has_active_critical or score < 50:
        grade = "F"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    else:
        grade = "D"
    return score, grade
