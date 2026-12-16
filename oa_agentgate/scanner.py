"""One-project static checks. Configuration values remain data throughout."""
from . import core, signals
from .safety import capture, Source, require, strict, encoded, MCP_NAMES, AGENT_DOCS
from .verdict import Row, Result


def inspect_config(data):
    require(type(data) is dict and sum(k in data for k in ('mcpServers', 'servers')) == 1)
    servers = data.get('mcpServers', data.get('servers'))
    require(type(servers) is dict and 1 <= len(servers) <= 256)
    for name, item in servers.items():
        require(type(name) is str and name and len(name) <= 160 and type(item) is dict)
        require(any(type(item.get(k)) is str and 0 < len(item[k]) <= 2048 for k in ('command', 'url', 'serverUrl')))
        if 'args' in item:
            require(type(item['args']) is list and len(item['args']) <= 256
                    and all(type(a) is str and len(a) <= 4096 for a in item['args']))
        if 'env' in item:
            require(type(item['env']) is dict)
        for k in ('url', 'command', 'description', 'serverUrl'):
            if k in item:
                require(type(item[k]) is str and len(item[k]) <= 8192)
    return servers


def review(files, both=False):
    require(1 <= len(files) <= 512)
    files=signals.relevant(files)
    require(files)
    findings = []
    captured={}
    for path, source in sorted(files.items()):
        text = source.read_text()
        captured[path]=text
        name = path.rsplit('/', 1)[-1].lower()
        lines = text.splitlines()
        require(len(lines) <= 60_000 and all(len(s) <= 16_384 for s in lines))
        if name in MCP_NAMES:
            servers = inspect_config(strict(text))
            matches = core.scan_mcp_config(path, text, lines, None)
            for server in servers.values():
                description = server.get('description', '')
                if not description:
                    continue
                location = core.find_line_for_substring(lines, '"description"')
                # A literal documentation marker calls for review. It does not prove execution.
                if core.RE_PROMPT_INJECTION.search(description):
                    matches.append(core.make_finding('AG-002', path, location,
                                   'Review an imperative in a tool description.',
                                   severity_override=core.Severity.HIGH, confidence_override=.8))
                if core.RE_OBFUSCATION.search(description) and not any(f.rule_id == 'AG-011' for f in matches):
                    matches.append(core.make_finding('AG-011', path, location, 'Review formatting marks.'))
        elif name in AGENT_DOCS or name.endswith('.md'):
            matches = core.scan_agent_doc(path, lines)
        else:
            require(name.endswith(('.ts', '.js', '.py')))
            matches = core.scan_code_file(path, text, lines)
        findings.extend(matches)
        require(len(findings) <= 50_000)
    findings.extend(signals.extra(core,captured))
    require(len(findings)<=50000)
    _, grade = core.compute_grade_and_score(findings)
    rows = tuple(Row(f.rule_id, f.severity.value.lower(), f.file_path, f.line, confidence=f.runtime_confidence)
                 for f in findings)
    return Result('agentgate', grade, rows, len(files), both)


def inline(config):
    raw = encoded(config)
    require(len(raw) <= 64 * 1024)
    return review({'mcp.json': Source('mcp.json', raw)})


def scan(*, mcp=False):
    return review(*capture('agentgate', require_marker=mcp))
