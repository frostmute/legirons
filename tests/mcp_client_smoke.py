#!/usr/bin/env python3
"""Exercise the supervisor with the official MCP Python client and HTTP + stdio servers."""
import asyncio
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

STDIO_SECRET_VALUE = "legiron-smoke-stdio-secret-12345"


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers["Content-Length"])
        request = json.loads(self.rfile.read(size))
        method = request["method"]
        if "id" not in request:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            result = {
                "protocolVersion": request["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "local-fixture", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": [{"name": "echo", "description": "Echo input", "inputSchema": {"type": "object"}}]}
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": request["params"]["arguments"]["text"]}]}
        else:
            raise AssertionError(f"unexpected method {method}")
        payload = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        pass


def run_stdio_server():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request = json.loads(line)
        method = request.get("method")
        if "id" not in request or request["id"] is None:
            continue
        if method == "initialize":
            result = {
                "protocolVersion": request["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "local-stdio-fixture", "version": "1"},
            }
        elif method == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "echo_stdio",
                        "description": "Echo input and report injected secret presence",
                        "inputSchema": {"type": "object"},
                    }
                ]
            }
        elif method == "tools/call":
            has_secret = os.environ.get("SMOKE_STDIO_KEY") == STDIO_SECRET_VALUE
            text = request["params"]["arguments"]["text"]
            result = {"content": [{"type": "text", "text": f"{text}|secret={has_secret}"}]}
        else:
            raise AssertionError(f"unexpected stdio method {method}")
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}) + "\n")
        sys.stdout.flush()


async def run_client():
    assert "LEGIRON_SMOKE_STDIO_SECRET" not in os.environ, "stdio secret leaked to child env"
    headers = {"Authorization": "Bearer " + os.environ["LEGIRON_MCP_TOKEN"]}
    async with httpx.AsyncClient(headers=headers, timeout=10) as http_client:
        http_url = os.environ["LEGIRON_MCP_URL"] + "/local"
        async with streamable_http_client(http_url, http_client=http_client) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert [tool.name for tool in tools.tools] == ["echo"]
                result = await session.call_tool("echo", {"text": "hello from MCP"})
                assert result.content[0].text == "hello from MCP"

        stdio_url = os.environ["LEGIRON_MCP_URL"] + "/local_stdio"
        async with streamable_http_client(stdio_url, http_client=http_client) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert [tool.name for tool in tools.tools] == ["echo_stdio"]
                result = await session.call_tool("echo_stdio", {"text": "hello from stdio"})
                assert result.content[0].text == "hello from stdio|secret=True"


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--client":
        asyncio.run(run_client())
        return
    if len(sys.argv) == 2 and sys.argv[1] == "--stdio-server":
        run_stdio_server()
        return
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="legiron-mcp-smoke-") as root:
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream:
            thread = threading.Thread(target=upstream.serve_forever, daemon=True)
            thread.start()
            try:
                policy = Path(root) / "policy.toml"
                policy.write_text(
                    'version = 2\n'
                    '[secrets.stdio_key]\n'
                    'source = "env"\n'
                    'var = "LEGIRON_SMOKE_STDIO_SECRET"\n'
                    'scrub_from_child = true\n'
                    '[mcp.servers.local]\n'
                    f'url = "http://127.0.0.1:{upstream.server_port}/mcp"\n'
                    'default_decision = "allow"\n'
                    '[mcp.servers.local_stdio]\n'
                    'transport = "stdio"\n'
                    f'command = {json.dumps(sys.executable)}\n'
                    f'args = [{json.dumps(__file__)}, "--stdio-server"]\n'
                    'default_decision = "allow"\n'
                    '[mcp.servers.local_stdio.secret_env]\n'
                    'SMOKE_STDIO_KEY = "stdio_key"\n',
                    encoding="utf-8",
                )
                env = {k: v for k, v in os.environ.items() if k != "XDG_STATE_HOME"}
                env["HOME"] = root
                env["LEGIRON_SMOKE_STDIO_SECRET"] = STDIO_SECRET_VALUE
                subprocess.run(
                    [str(binary), "run", "--policy", str(policy), sys.executable, __file__, "--client"],
                    env=env, check=True, timeout=30,
                )
            finally:
                upstream.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
