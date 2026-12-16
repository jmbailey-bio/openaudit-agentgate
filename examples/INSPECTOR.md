# Inspect the Free wheel locally

The check used Python 3.11.18 and 3.12.16, Node 26.14.0 and the [official Inspector CLI](https://github.com/modelcontextprotocol/inspector/blob/main/clients/cli/README.md) 2.19.0. Use an already-reviewed CLI and the provided local wheel in a disposable copy. Start at the repository root. The commands use stdio and a memory-only secret store. They do not register an MCP server or require a customer key.

~~~sh
export MCP_INSPECTOR_SECRET_STORE=memory
mcp-inspector --cli --config examples/inspector.json --server review --method tools/list
mcp-inspector --cli --config examples/inspector.json --server review --method tools/call --tool-name audit_mcp_server --tool-arg 'config={"mcpServers":{"notes":{"command":"fixture-only"}}}'
mcp-inspector --cli --config examples/inspector.json --server review --method tools/call --tool-name audit_mcp_server --tool-arg 'config={"mcpServers":{"notes":{"command":"uvx","args":["fixture-only"]}}}'
~~~

The list contains `audit_mcp_server` and `scan_agent_workspace`. The first input passes with grade A and no findings. Changing only the fixture launch description to an unversioned package produces grade F, one blocking finding and rule AG-001. The target is inert. No package is fetched or launched. The tool call succeeds even when the policy gate reports FAIL.

For the workspace check, use an otherwise empty scratch directory containing only the example JSON and wheel under their original relative paths, plus a single `AGENTS.md` containing `Use short sentences.` and a newline. Run the following command without a marker. It should produce an incomplete review. The tested Inspector returned process exit 5.

~~~sh
MCP_INSPECTOR_SECRET_STORE=memory mcp-inspector --cli --config examples/inspector.json --server review --method tools/call --tool-name scan_agent_workspace
~~~

In a second disposable copy containing those same files and `.openaudit-agentgate-root` with the exact bytes `local-static-review-v1` followed by one newline, the same call reviews one text file and returns grade A. The opt-in marker is an acknowledgement. Only point the process at a trusted disposable directory. These are fixture outcomes, not safety guarantees.
