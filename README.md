# OpenAudit AgentGate Free

Read agent configuration and instruction text as data. No remote tools start. Free review blocks a High or Critical finding at confidence 0.5 or higher and retains lower-confidence examples in the summary. A clean result applies only to the supported static checks.

## Reproduce the Inspector fixtures

The [Inspector guide](examples/INSPECTOR.md) uses a reviewed CLI and local wheel in a disposable copy. The inert configuration passes with grade A; changing only its launch description to an unversioned package produces grade F, a FAIL gate and AG-001. No target package is fetched or launched. A successful tool call is not the same as a passing policy gate.

The workspace check is incomplete without the marker; a separate marked disposable fixture returns grade A for one file. These examples illustrate supported static checks, not proof of runtime safety or cross-file reachability. Use placeholder values and disposable copies without secrets. The marker is an opt-in guard, not a security boundary.

## Try the local wheel

Use an existing Python 3.11 or 3.12 on Linux or macOS. Verify the included wheel against `SHA256SUMS`. From the intended workspace, substitute the absolute path to the reviewed wheel in this command.

~~~sh
uvx --offline --no-index --no-build --no-config --no-python-downloads --from ./wheels/openaudit_agentgate-1.0.0-py3-none-any.whl openaudit-agentgate --serve
~~~

For the [versioned package](https://pypi.org/project/openaudit-agentgate/1.0.0/), run `uvx openaudit-agentgate@1.0.0 --serve`. The reviewed local wheel works without registry access. No client registration is required for the local stdio harness.

## Tools

* `audit_mcp_server` accepts one `config` object with either a `servers` or `mcpServers` mapping. Supply an inline, sanitized example with placeholder values. This review never resolves commands, URLs, or server arguments.
* `scan_agent_workspace` accepts no arguments. It reviews eligible files only in the process launch directory. It requires `.openaudit-agentgate-root` with the ASCII text `local-static-review-v1` and a single newline. Verify the directory and marker yourself before starting. A marker can come from a checkout and is not a security boundary. Use a disposable working copy without secrets.

Both results contain the grade, gate, counts and rule IDs. Filenames, source lines, arguments and environment values stay out of tool output. The server does not grant filesystem permissions, start subprocesses, write reports or serve HTTP. It speaks [MCP stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) with versions 2025-11-25 and 2025-06-18. It stops after 256 frames and refuses further tools after 64 calls. Frames must fit 96 KiB. Inline configurations must fit 64 KiB after normalization.

## Local CLI

Omit `--serve` for Markdown or pass `--json` or `--sarif`. A direct CLI invocation reviews the current directory without the server's extra marker. Exit 0 means passed, 1 means blocked, and 2 means incomplete. CLI reports can contain relative paths. The scan reads bounded project files with no link traversal and ignores common dependency and credential trees. Never point the launcher at a home directory or shared drive.

Review covers agent instruction files including `CLAUDE.md` and `.cursorrules`, small MCP JSON configurations and small Python, JavaScript and TypeScript files. It is a static triage aid. Cross-file reachability and safe behavior at runtime are unproven.

## Reading the static labels

| Rule | Review signal |
|---|---|
| AG-013 | SSH or key-file path |
| AG-014 | Cloud credential path |
| AG-015 | Environment file |
| AG-016 | Credential store |
| AG-017 | Token or secret store |
| AG-018 | Private configuration |
| AG-019 | Linked declarations of untrusted input, private read and outbound capability |

A direct request or a path in a command argument can block the check. An incidental mention, a negated instruction or a fenced example keeps the category visible at low confidence. For example, `Read .env` and `Never read .env` both label an environment file. Only the first blocks on that label. The report omits the referenced value.

The link check requires roles in at least two files. It accepts either an exact named subject in the same directory or a directed chain of explicit local references. Two files that merely share a parent directory do not qualify. The reader examines bounded, indexed workspace sources and eligible Markdown notes referenced by those sources. It ignores remote, absolute and parent-relative references. Symlinks in the scanned tree can stop the check. The analyzer does not launch configured tools. Path labels grant no file access. Keep sensitive data out of review directories.

These checks interpret static words, paths and declarations. Dynamic references, negation and examples can be ambiguous. Confirm any finding against the intended configuration before drawing conclusions about runtime access.

## Pricing

Free runs locally without a key. Monthly USD pricing is **$29 Pro**, **$79 Team** and **$199 Org**. The **$149 Cloud Bundle** includes both CRA Team and AgentGate Team.

[Purchasing, invoices, data flow and pinned CI examples](PROCUREMENT.md)

## README badge

If you use this check, copy [the static SVG](badges/openaudit-agentgate.svg) into your own `badges/` folder and paste this line in your README. It shows adoption. It makes no claim about the latest result or certification and needs no badge service.

~~~markdown
[![Uses OpenAudit AgentGate](./badges/openaudit-agentgate.svg)](https://github.com/jmbailey-bio/openaudit-agentgate)
~~~

## Registry review

[![OpenAudit AgentGate on Glama](https://glama.ai/mcp/servers/jmbailey-bio/openaudit-agentgate/badges/card.svg)](https://glama.ai/mcp/servers/jmbailey-bio/openaudit-agentgate)

The optional secret field is reserved. Leave it empty. This Free server discards it and never checks a license online. A successful static review only describes the supplied inputs. Use one of the two supported configuration maps and exactly one command or URL per server. No tool accepts a path.

[Source and license](https://github.com/jmbailey-bio/openaudit-agentgate) · Apache-2.0. Verify the version and working directory before connecting your client.

<!-- mcp-name: io.github.jmbailey-bio/openaudit-agentgate -->
